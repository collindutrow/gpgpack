//! Create private directories atomically with a protected process user ACL.

use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::Path, ptr};

#[repr(C)]
struct Attributes {
    size: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        buffer: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidA(sid: *mut c_void, text: *mut *mut std::ffi::c_char) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        s: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn CreateDirectoryW(path: *const u16, attrs: *const Attributes) -> i32;
    fn LocalFree(block: *mut c_void) -> *mut c_void;
}

fn user_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // TOKEN_USER begins with a SID pointer. Keep the aligned token buffer
    // alive through conversion. Any unsupported token size fails closed.
    let mut user = [0usize; 128];
    let mut needed = 0;
    let mut text = ptr::null_mut();

    // SAFETY: the handles and output pointers are valid for each call.
    // TOKEN_QUERY = 8, TokenUser = 1. Windows owns the returned SID text
    // until LocalFree; copy it before releasing the allocation.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), 8, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }

        let ok = GetTokenInformation(
            token,
            1,
            user.as_mut_ptr().cast(),
            std::mem::size_of_val(&user) as u32,
            &mut needed,
        );
        let error = io::Error::last_os_error();
        CloseHandle(token);

        if ok == 0 {
            return Err(error);
        }

        if ConvertSidToStringSidA(user[0] as *mut c_void, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }

        let sid = std::ffi::CStr::from_ptr(text)
            .to_string_lossy()
            .into_owned();
        LocalFree(text.cast());

        Ok(sid)
    }
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();

    // D:P blocks inherited permissions. OI and CI propagate the current
    // user's full access to files and subdirectories from creation time.
    let acl: Vec<u16> = format!("D:P(A;OICI;FA;;;{})", user_sid()?)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut attrs = Attributes {
        size: std::mem::size_of::<Attributes>() as u32,
        descriptor: ptr::null_mut(),
        inherit: 0,
    };

    // SAFETY: both UTF-16 buffers are terminated and live for the calls. The
    // descriptor is allocated by Windows and freed once after CreateDirectory.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            1,
            &mut attrs.descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }

        let result = if CreateDirectoryW(path.as_ptr(), &attrs) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        LocalFree(attrs.descriptor);

        result
    }
}
