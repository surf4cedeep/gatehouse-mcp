//! Windows Job Object (KILL_ON_JOB_CLOSE) + hidden child process spawning.
//!
//! Guarantees that closing or killing the Tauri shell terminates both the
//! Python core (gatehouse-core.exe) and Go sidecar (gatehouse-net.exe) with
//! zero surviving processes and zero visible console windows.

use std::path::Path;
use std::process::{Child, Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub struct WinJob {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for WinJob {}
#[cfg(windows)]
unsafe impl Sync for WinJob {}

#[cfg(windows)]
impl WinJob {
    pub fn adopt_self() -> Result<Self, String> {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let job = Self::create_kill_on_close()?;
        // Adopting self means every spawned child inherits the job with no race.
        unsafe {
            let _ = AssignProcessToJobObject(job.handle, GetCurrentProcess());
        }
        Ok(job)
    }

    /// Assign an already-running child to this job (used by tests; the app adopts itself).
    pub fn assign_child(&self, child: &Child) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle() as _) != 0 }
    }

    pub fn create_kill_on_close() -> Result<Self, String> {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return Err("CreateJobObjectW failed".into());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(h);
                return Err("SetInformationJobObject failed".into());
            }
            Ok(Self { handle: h })
        }
    }
}

#[cfg(windows)]
impl Drop for WinJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[cfg(not(windows))]
pub struct WinJob;

#[cfg(not(windows))]
impl WinJob {
    pub fn adopt_self() -> Result<Self, String> {
        Ok(Self)
    }
}

/// Spawn a child process strictly hidden (CREATE_NO_WINDOW) with piped stdout.
pub fn spawn_hidden(exe: &Path, args: &[&str]) -> std::io::Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Windows holds is what we asked for (struct layout and flags).
    #[cfg(windows)]
    #[test]
    fn winsys_job_is_created_with_the_limits_we_set() {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::System::JobObjects::{
            JobObjectExtendedLimitInformation, QueryInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        let job = WinJob::create_kill_on_close().expect("job");
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(
            info.BasicLimitInformation.LimitFlags,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK
        );
    }

    /// Never adopt the test process itself — closing a KILL_ON_JOB_CLOSE
    /// job that holds the test runner silently ended `cargo test` with exit 0 and
    /// skipped every later test. Prove the guarantee on a child instead.
    #[cfg(windows)]
    #[test]
    fn job_object_kills_child_when_closed() {
        let job = WinJob::create_kill_on_close().expect("job");
        let mut child = Command::new("cmd")
            .args(["/c", "ping -n 30 127.0.0.1 >NUL"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn child");
        assert!(job.assign_child(&child), "child must join the job");
        assert!(child.try_wait().unwrap().is_none(), "child still running before close");
        drop(job);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut exited = false;
        while std::time::Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !exited {
            let _ = child.kill();
        }
        assert!(exited, "closing the job must terminate the child (KILL_ON_JOB_CLOSE)");
    }
}
