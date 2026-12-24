//! Only the verified setup process runs as administrator.
use super::{verify_file, Release, FILE, SETUP};
use std::{
    fs,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0},
        System::{
            Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
            Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
        },
        UI::Shell::{
            ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
            SHELLEXECUTEINFOW,
        },
    },
};

pub(super) fn installed(exe: &Path) -> bool {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let location = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptarch")
        .and_then(|key| key.get_value::<String, _>("InstallLocation"));
    location.is_ok_and(|dir| {
        let expected = Path::new(&dir).join(FILE);
        matches!((expected.canonicalize(), exe.canonicalize()), (Ok(a), Ok(b)) if a == b)
    })
}

pub(super) fn install(
    exe: &Path,
    work: &Path,
    release: &Release,
    bytes: &[u8],
) -> Result<(), String> {
    let app = release
        .files
        .get(FILE)
        .ok_or("Missing application hash in the signed release.")?;
    let setup = release
        .files
        .get(SETUP)
        .ok_or("Missing installer hash in the signed release.")?;
    let dir = work.join(uuid::Uuid::new_v4().to_string());
    let path = dir.join(SETUP);
    let disk = |e: io::Error| format!("Couldn't stage the installer: {e}");
    fs::create_dir_all(work)
        .and_then(|_| fs::create_dir(&dir))
        .map_err(disk)?;
    let result = (|| {
        {
            let mut f = fs::File::create_new(&path).map_err(disk)?;
            f.write_all(bytes)
                .and_then(|_| f.sync_all())
                .map_err(disk)?;
        }
        // Recheck on disk and prohibit writes, deletes and renames through UAC.
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .map_err(disk)?;
        let mut staged = Vec::new();
        (&locked)
            .take(setup.size + 1)
            .read_to_end(&mut staged)
            .map_err(disk)?;
        verify_file(setup, &staged)?;
        drop(staged);
        run_setup(&path, exe.parent().ok_or("Missing install directory.")?)?;
        let installed = fs::read(exe).map_err(|e| format!("Couldn't read the updated app: {e}"))?;
        verify_file(app, &installed)
            .map_err(|_| "Installed app didn't match the release. Restart cancelled.".to_string())
    })();
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(dir);
    result
}

fn run_setup(path: &Path, cwd: &Path) -> Result<(), String> {
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (file, directory) = (wide(path), wide(cwd));
    let mut launch = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: file.as_ptr(),
        lpParameters: w!("/S"),
        lpDirectory: directory.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    // The updater owns this thread. The UTF-16 buffers live through ShellExecuteExW.
    unsafe {
        let hr = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        if hr < 0 {
            return Err("Could not initialize Windows setup.".into());
        }
        let ok = ShellExecuteExW(&mut launch);
        let error = io::Error::last_os_error();
        CoUninitialize();
        if ok == 0 {
            return Err(if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "Update cancelled. Cryptarch is still running.".into()
            } else {
                format!("Couldn't start the installer: {error}")
            });
        }
        let handle = launch.hProcess;
        if handle.is_null() {
            return Err("Windows didn't return the installer process.".into());
        }
        let mut exit = 0;
        let success = WaitForSingleObject(handle, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(handle, &mut exit) != 0
            && exit == 0;
        CloseHandle(handle);
        if !success {
            return Err("Setup failed. Close other copies of Cryptarch and retry.".into());
        }
    }
    Ok(())
}
