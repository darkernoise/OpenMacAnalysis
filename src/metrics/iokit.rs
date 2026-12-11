// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 Joel Blackthorne
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Safe Rust wrappers around macOS `IOKit` and `CoreFoundation` C APIs.
//!
//! Provides RAII ownership guards (`CfOwned` and `IoObject`) to guarantee
//! deterministic `CFRelease` / `IOObjectRelease` cleanup, dictionary value
//! extractors for `PerformanceStatistics` and device metadata, and recursive
//! IORegistry plane traversal helpers (`IOService`, `IODeviceTree`, `IOUSB`).

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};

/// Opaque immutable pointer to any `CoreFoundation` object.
pub type CFTypeRef = *const c_void;
/// Opaque immutable pointer to a `CoreFoundation` `CFDictionary`.
pub type CFDictionaryRef = *const c_void;
/// Opaque mutable pointer to a `CoreFoundation` `CFMutableDictionary`.
pub type CFMutableDictionaryRef = *mut c_void;
/// Opaque immutable pointer to a `CoreFoundation` `CFString`.
pub type CFStringRef = *const c_void;
/// Opaque immutable pointer to a `CoreFoundation` `CFNumber`.
pub type CFNumberRef = *const c_void;
/// Opaque pointer to a `CoreFoundation` `CFAllocator` (null denotes the default allocator).
pub type CFAllocatorRef = *const c_void;
/// Signed index and length type used by `CoreFoundation` APIs (in elements or bytes).
pub type CFIndex = isize;
/// Character encoding identifier used by `CFString` conversion APIs.
pub type CFStringEncoding = u32;
/// Numeric storage format discriminant used by `CFNumberGetValue`.
pub type CFNumberType = isize;

/// Mach port right handle (`mach_port_t`), where `0` represents `MACH_PORT_NULL`.
pub type mach_port_t = u32;
/// Generic `IOKit` kernel object handle (`io_object_t`), where `0` is an invalid handle.
pub type io_object_t = mach_port_t;
/// `IOKit` service or child-entry iterator handle (`io_iterator_t`).
pub type io_iterator_t = io_object_t;
/// `IOKit` IORegistry entry handle (`io_registry_entry_t`).
pub type io_registry_entry_t = io_object_t;
/// Mach kernel return status code (`kern_return_t`), where `0` indicates success.
pub type kern_return_t = i32;

/// `CoreFoundation` string encoding constant representing UTF-8 (`0x0800_0100`).
pub const kCFStringEncodingUTF8: CFStringEncoding = 0x0800_0100;
/// `CFNumberType` constant for signed 64-bit integers (`i64`).
pub const kCFNumberSInt64Type: CFNumberType = 4;
/// `CFNumberType` constant for 64-bit IEEE 754 floating-point values (`f64`).
pub const kCFNumberFloat64Type: CFNumberType = 6;
/// Default `IOKit` main Mach port (`kIOMainPortDefault` = `0`).
pub const kIOMainPortDefault: mach_port_t = 0;
/// Mach kernel success status code (`KERN_SUCCESS` = `0`).
pub const KERN_SUCCESS: kern_return_t = 0;

// Raw C FFI bindings into macOS CoreFoundation and IOKit frameworks.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Decrements the retain count of a `CoreFoundation` object, freeing it at zero.
    ///
    /// # Parameters
    ///
    /// - `cf`: Non-null `CoreFoundation` object reference to release.
    pub fn CFRelease(cf: CFTypeRef);
    /// Returns the runtime `CFTypeID` identifying the concrete class of `cf`.
    ///
    /// # Parameters
    ///
    /// - `cf`: Non-null `CoreFoundation` object reference.
    ///
    /// # Returns
    ///
    /// The opaque runtime type identifier for `cf`.
    pub fn CFGetTypeID(cf: CFTypeRef) -> usize;
    /// Returns the runtime `CFTypeID` for `CFString` objects.
    ///
    /// # Returns
    ///
    /// The type identifier shared by all `CFString` instances.
    pub fn CFStringGetTypeID() -> usize;
    /// Returns the runtime `CFTypeID` for `CFNumber` objects.
    ///
    /// # Returns
    ///
    /// The type identifier shared by all `CFNumber` instances.
    pub fn CFNumberGetTypeID() -> usize;
    /// Returns the runtime `CFTypeID` for `CFDictionary` objects.
    ///
    /// # Returns
    ///
    /// The type identifier shared by all `CFDictionary` instances.
    pub fn CFDictionaryGetTypeID() -> usize;
    /// Returns the runtime `CFTypeID` for `CFBoolean` objects.
    ///
    /// # Returns
    ///
    /// The type identifier shared by all `CFBoolean` instances.
    pub fn CFBooleanGetTypeID() -> usize;
    /// Returns the runtime `CFTypeID` for `CFData` objects.
    ///
    /// # Returns
    ///
    /// The type identifier shared by all `CFData` instances.
    pub fn CFDataGetTypeID() -> usize;

    /// Extracts the boolean value from a `CFBoolean` reference.
    ///
    /// # Parameters
    ///
    /// - `boolean`: Valid `CFBoolean` object pointer.
    ///
    /// # Returns
    ///
    /// `true` if the `CFBoolean` represents `kCFBooleanTrue`, otherwise `false`.
    pub fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
    /// Returns the byte length of a `CFData` buffer.
    ///
    /// # Parameters
    ///
    /// - `the_data`: Valid `CFData` object pointer.
    ///
    /// # Returns
    ///
    /// Length of the underlying byte buffer in bytes.
    pub fn CFDataGetLength(the_data: CFTypeRef) -> CFIndex;
    /// Returns a read-only pointer to the contiguous byte storage of a `CFData` object.
    ///
    /// # Parameters
    ///
    /// - `the_data`: Valid `CFData` object pointer.
    ///
    /// # Returns
    ///
    /// Pointer to the first byte, or null if the buffer has no storage.
    pub fn CFDataGetBytePtr(the_data: CFTypeRef) -> *const u8;

    /// Allocates a new `CFString` from a NUL-terminated C string.
    ///
    /// # Parameters
    ///
    /// - `alloc`: Allocator reference, or null for the default allocator.
    /// - `c_str`: Pointer to a NUL-terminated byte string.
    /// - `encoding`: Character encoding of `c_str` (e.g., `kCFStringEncodingUTF8`).
    ///
    /// # Returns
    ///
    /// Newly owned `CFStringRef` (must be released with `CFRelease`), or null on failure.
    pub fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const c_char,
        encoding: CFStringEncoding,
    ) -> CFStringRef;
    /// Copies the contents of a `CFString` into a caller-supplied C string buffer.
    ///
    /// # Parameters
    ///
    /// - `the_string`: Source `CFStringRef`.
    /// - `buffer`: Destination byte buffer receiving the NUL-terminated string.
    /// - `buffer_size`: Capacity of `buffer` in bytes (including trailing NUL).
    /// - `encoding`: Target character encoding (e.g., `kCFStringEncodingUTF8`).
    ///
    /// # Returns
    ///
    /// `true` if conversion succeeded and fit inside `buffer`, otherwise `false`.
    pub fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: CFStringEncoding,
    ) -> bool;

    /// Returns the number of key-value entries in a `CFDictionary`.
    ///
    /// # Parameters
    ///
    /// - `the_dict`: Valid `CFDictionaryRef`.
    ///
    /// # Returns
    ///
    /// Entry count as a `CFIndex`.
    pub fn CFDictionaryGetCount(the_dict: CFDictionaryRef) -> CFIndex;
    /// Copies all keys and values from a `CFDictionary` into parallel caller buffers.
    ///
    /// # Parameters
    ///
    /// - `the_dict`: Valid `CFDictionaryRef`.
    /// - `keys`: Output buffer with capacity for at least `CFDictionaryGetCount(the_dict)` pointers.
    /// - `values`: Output buffer with capacity for at least `CFDictionaryGetCount(the_dict)` pointers.
    pub fn CFDictionaryGetKeysAndValues(
        the_dict: CFDictionaryRef,
        keys: *mut CFTypeRef,
        values: *mut CFTypeRef,
    );
    /// Looks up the unretained value associated with `key` in `the_dict`.
    ///
    /// # Parameters
    ///
    /// - `the_dict`: Valid `CFDictionaryRef`.
    /// - `key`: Key object pointer (typically a `CFStringRef`).
    ///
    /// # Returns
    ///
    /// Unretained `CFTypeRef` value if present, or null if absent.
    pub fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    /// Extracts a typed primitive numeric value from a `CFNumber`.
    ///
    /// # Parameters
    ///
    /// - `number`: Valid `CFNumberRef`.
    /// - `the_type`: Target numeric format (`kCFNumberSInt64Type` or `kCFNumberFloat64Type`).
    /// - `value_ptr`: Output pointer to storage matching `the_type`.
    ///
    /// # Returns
    ///
    /// `true` if extraction succeeded without lossy conversion failure, otherwise `false`.
    pub fn CFNumberGetValue(
        number: CFNumberRef,
        the_type: CFNumberType,
        value_ptr: *mut c_void,
    ) -> bool;

    /// Creates a matching dictionary selecting IOKit services of the named class.
    ///
    /// # Parameters
    ///
    /// - `name`: NUL-terminated IOKit class name (e.g., `"IOAccelerator"`).
    ///
    /// # Returns
    ///
    /// Owned `CFMutableDictionaryRef` matching dictionary, or null on failure.
    pub fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    /// Queries IOKit for all registered services matching `matching` and returns an iterator.
    ///
    /// # Parameters
    ///
    /// - `main_port`: IOKit main port (`kIOMainPortDefault`).
    /// - `matching`: Matching dictionary whose one reference is consumed by this call.
    /// - `existing`: Output pointer receiving the owned `io_iterator_t` handle.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IOServiceGetMatchingServices(
        main_port: mach_port_t,
        matching: CFDictionaryRef,
        existing: *mut io_iterator_t,
    ) -> kern_return_t;
    /// Advances an IOKit iterator and returns the next retained `io_object_t`.
    ///
    /// # Parameters
    ///
    /// - `iterator`: Active `io_iterator_t` handle.
    ///
    /// # Returns
    ///
    /// Next owned `io_object_t` handle, or `0` when the iterator is exhausted.
    pub fn IOIteratorNext(iterator: io_iterator_t) -> io_object_t;
    /// Releases one reference to an `IOKit` object handle.
    ///
    /// # Parameters
    ///
    /// - `object`: Owned `io_object_t` handle to release.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IOObjectRelease(object: io_object_t) -> kern_return_t;
    /// Copies the IOKit class name of `object` as an owned `CFString`.
    ///
    /// # Parameters
    ///
    /// - `object`: Valid `io_object_t` handle.
    ///
    /// # Returns
    ///
    /// Owned `CFStringRef` naming the class (must be released with `CFRelease`), or null.
    pub fn IOObjectCopyClass(object: io_object_t) -> CFStringRef;
    /// Returns the root entry of the IORegistry hierarchy.
    ///
    /// # Parameters
    ///
    /// - `main_port`: IOKit main port (`kIOMainPortDefault`).
    ///
    /// # Returns
    ///
    /// Owned root `io_registry_entry_t` handle, or `0` on failure.
    pub fn IORegistryGetRootEntry(main_port: mach_port_t) -> io_registry_entry_t;
    /// Copies the IORegistry entry name into a caller-supplied 128-byte buffer.
    ///
    /// # Parameters
    ///
    /// - `entry`: Target `io_registry_entry_t` handle.
    /// - `name`: Output buffer of at least 128 bytes (`io_name_t`) receiving the NUL-terminated name.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IORegistryEntryGetName(
        entry: io_registry_entry_t,
        name: *mut c_char,
    ) -> kern_return_t;
    /// Retrieves the globally unique 64-bit IORegistry ID of `entry`.
    ///
    /// # Parameters
    ///
    /// - `entry`: Target `io_registry_entry_t` handle.
    /// - `entry_id`: Output pointer receiving the 64-bit registry entry identifier.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IORegistryEntryGetRegistryEntryID(
        entry: io_registry_entry_t,
        entry_id: *mut u64,
    ) -> kern_return_t;
    /// Creates an iterator over direct child entries of `entry` in the specified IORegistry plane.
    ///
    /// # Parameters
    ///
    /// - `entry`: Parent `io_registry_entry_t` handle.
    /// - `plane`: NUL-terminated plane name (e.g., `"IOService"`, `"IODeviceTree"`, `"IOUSB"`).
    /// - `iterator`: Output pointer receiving the owned child `io_iterator_t`.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IORegistryEntryGetChildIterator(
        entry: io_registry_entry_t,
        plane: *const c_char,
        iterator: *mut io_iterator_t,
    ) -> kern_return_t;
    /// Allocates a `CFMutableDictionary` containing all properties of an IORegistry entry.
    ///
    /// # Parameters
    ///
    /// - `entry`: Target `io_registry_entry_t` handle.
    /// - `properties`: Output pointer receiving the newly owned property dictionary.
    /// - `allocator`: Allocator reference, or null for the default allocator.
    /// - `options`: Reserved option bitmask (pass `0`).
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    pub fn IORegistryEntryCreateCFProperties(
        entry: io_registry_entry_t,
        properties: *mut CFMutableDictionaryRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> kern_return_t;
}

/// RAII wrapper for owned CoreFoundation objects that automatically calls `CFRelease` on drop.
pub struct CfOwned(
    /// Non-null raw `CoreFoundation` object pointer owned by this guard.
    CFTypeRef,
);

impl CfOwned {
    /// Takes ownership of a raw `CoreFoundation` pointer if it is non-null.
    ///
    /// # Parameters
    ///
    /// - `ptr`: Owned `CFTypeRef` returned by a `Create`/`Copy` CoreFoundation or IOKit API.
    ///
    /// # Returns
    ///
    /// `Some(CfOwned)` if `ptr` is non-null, or `None` if `ptr` is null.
    pub fn new(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }

    /// Borrows the underlying raw `CFTypeRef` without transferring ownership.
    ///
    /// # Returns
    ///
    /// The wrapped non-null `CFTypeRef` pointer.
    pub fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for CfOwned {
    /// Releases the owned `CoreFoundation` object via `CFRelease`.
    fn drop(&mut self) {
        // RAII cleanup: release the CoreFoundation retain count when the guard leaves scope.
        #[cfg(target_os = "macos")]
        unsafe {
            if !self.0.is_null() {
                CFRelease(self.0);
            }
        }
    }
}

/// RAII wrapper for an owned IOKit object handle that automatically calls `IOObjectRelease` on drop.
pub struct IoObject(
    /// Non-zero raw `IOKit` object Mach port handle owned by this guard.
    io_object_t,
);

impl IoObject {
    /// Takes ownership of a raw IOKit handle if it is non-zero.
    ///
    /// # Parameters
    ///
    /// - `handle`: Owned `io_object_t` handle returned by an IOKit API.
    ///
    /// # Returns
    ///
    /// `Some(IoObject)` if `handle != 0`, or `None` for the null handle (`0`).
    pub fn new(handle: io_object_t) -> Option<Self> {
        if handle == 0 {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// Returns the underlying raw `io_object_t` handle without transferring ownership.
    ///
    /// # Returns
    ///
    /// The wrapped non-zero `io_object_t` handle.
    pub fn raw(&self) -> io_object_t {
        self.0
    }
}

impl Drop for IoObject {
    /// Releases the owned `IOKit` object handle via `IOObjectRelease`.
    fn drop(&mut self) {
        // RAII cleanup: release the kernel IOKit object reference when the guard leaves scope.
        #[cfg(target_os = "macos")]
        unsafe {
            if self.0 != 0 {
                IOObjectRelease(self.0);
            }
        }
    }
}

/// Allocates an owned UTF-8 `CFString` from a Rust string slice.
///
/// # Parameters
///
/// - `s`: Rust UTF-8 string slice (must not contain interior NUL bytes).
///
/// # Returns
///
/// `Some(CfOwned)` wrapping the new `CFString`, or `None` if `s` contains a NUL byte
/// or `CoreFoundation` allocation fails.
#[cfg(target_os = "macos")]
pub fn make_cf_string(s: &str) -> Option<CfOwned> {
    let cstr = CString::new(s).ok()?;
    let cf = unsafe {
        CFStringCreateWithCString(std::ptr::null(), cstr.as_ptr(), kCFStringEncodingUTF8)
    };
    CfOwned::new(cf)
}

/// Converts a borrowed `CFString` reference into an owned Rust `String`.
///
/// # Parameters
///
/// - `cf`: Borrowed `CFTypeRef` expected to be a `CFString`.
///
/// # Returns
///
/// `Some(String)` containing the UTF-8 contents (up to 511 bytes), or `None` if `cf`
/// is null, is not a `CFString`, or exceeds the fixed stack buffer.
#[cfg(target_os = "macos")]
pub fn cf_string_to_rust(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    // Verify runtime CFTypeID before copying UTF-8 bytes into a stack buffer.
    unsafe {
        if CFGetTypeID(cf) != CFStringGetTypeID() {
            return None;
        }
        let mut buf = [0u8; 512];
        let ok = CFStringGetCString(
            cf,
            buf.as_mut_ptr() as *mut c_char,
            buf.len() as CFIndex,
            kCFStringEncodingUTF8,
        );
        if ok {
            let cstr = CStr::from_ptr(buf.as_ptr() as *const c_char);
            Some(cstr.to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

/// Extracts a signed 64-bit integer from a borrowed `CFNumber` reference.
///
/// # Parameters
///
/// - `cf`: Borrowed `CFTypeRef` expected to be a `CFNumber`.
///
/// # Returns
///
/// `Some(i64)` on success, or `None` if `cf` is null, not a `CFNumber`, or cannot
/// be represented as a signed 64-bit integer.
#[cfg(target_os = "macos")]
pub fn cf_number_to_i64(cf: CFTypeRef) -> Option<i64> {
    if cf.is_null() {
        return None;
    }
    // Confirm the object is a CFNumber before querying its 64-bit signed value.
    unsafe {
        if CFGetTypeID(cf) != CFNumberGetTypeID() {
            return None;
        }
        let mut val: i64 = 0;
        if CFNumberGetValue(
            cf,
            kCFNumberSInt64Type,
            &mut val as *mut i64 as *mut c_void,
        ) {
            Some(val)
        } else {
            None
        }
    }
}

/// Extracts a 64-bit floating-point number from a borrowed `CFNumber` reference.
///
/// # Parameters
///
/// - `cf`: Borrowed `CFTypeRef` expected to be a `CFNumber`.
///
/// # Returns
///
/// `Some(f64)` on success, or `None` if `cf` is null, not a `CFNumber`, or conversion fails.
#[cfg(target_os = "macos")]
pub fn cf_number_to_f64(cf: CFTypeRef) -> Option<f64> {
    if cf.is_null() {
        return None;
    }
    // Confirm the object is a CFNumber before querying its 64-bit float value.
    unsafe {
        if CFGetTypeID(cf) != CFNumberGetTypeID() {
            return None;
        }
        let mut val: f64 = 0.0;
        if CFNumberGetValue(
            cf,
            kCFNumberFloat64Type,
            &mut val as *mut f64 as *mut c_void,
        ) {
            Some(val)
        } else {
            None
        }
    }
}

/// Looks up an unretained `CFTypeRef` value by string key in a `CFDictionary`.
///
/// # Parameters
///
/// - `dict`: Borrowed `CFDictionaryRef` to query.
/// - `key`: UTF-8 dictionary key name.
///
/// # Returns
///
/// `Some(CFTypeRef)` if the key exists and maps to a non-null value, otherwise `None`.
#[cfg(target_os = "macos")]
pub fn dict_get_value(dict: CFDictionaryRef, key: &str) -> Option<CFTypeRef> {
    if dict.is_null() {
        return None;
    }
    let cf_key = make_cf_string(key)?;
    let val = unsafe { CFDictionaryGetValue(dict, cf_key.as_ptr()) };
    if val.is_null() {
        None
    } else {
        Some(val)
    }
}

/// Looks up a string property by key in a `CFDictionary`.
///
/// # Parameters
///
/// - `dict`: Borrowed `CFDictionaryRef` to query.
/// - `key`: UTF-8 dictionary key name.
///
/// # Returns
///
/// `Some(String)` if the key exists and holds a `CFString`, otherwise `None`.
#[cfg(target_os = "macos")]
pub fn dict_get_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
    dict_get_value(dict, key).and_then(cf_string_to_rust)
}

/// Looks up a signed 64-bit integer property by key in a `CFDictionary`.
///
/// # Parameters
///
/// - `dict`: Borrowed `CFDictionaryRef` to query.
/// - `key`: UTF-8 dictionary key name.
///
/// # Returns
///
/// `Some(i64)` if the key exists and holds an integer `CFNumber`, otherwise `None`.
#[cfg(target_os = "macos")]
pub fn dict_get_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
    dict_get_value(dict, key).and_then(cf_number_to_i64)
}

/// Looks up a 64-bit floating-point property by key in a `CFDictionary`.
///
/// # Parameters
///
/// - `dict`: Borrowed `CFDictionaryRef` to query.
/// - `key`: UTF-8 dictionary key name.
///
/// # Returns
///
/// `Some(f64)` if the key exists and holds a numeric `CFNumber`, otherwise `None`.
#[cfg(target_os = "macos")]
pub fn dict_get_f64(dict: CFDictionaryRef, key: &str) -> Option<f64> {
    dict_get_value(dict, key).and_then(cf_number_to_f64)
}

/// Looks up a nested `CFDictionary` property by key in a `CFDictionary`.
///
/// # Parameters
///
/// - `dict`: Borrowed parent `CFDictionaryRef` to query.
/// - `key`: UTF-8 dictionary key name.
///
/// # Returns
///
/// `Some(CFDictionaryRef)` if the key exists and refers to a `CFDictionary`, otherwise `None`.
#[cfg(target_os = "macos")]
pub fn dict_get_dict(dict: CFDictionaryRef, key: &str) -> Option<CFDictionaryRef> {
    let val = dict_get_value(dict, key)?;
    // Validate runtime type before returning the borrowed nested dictionary pointer.
    unsafe {
        if CFGetTypeID(val) == CFDictionaryGetTypeID() {
            Some(val)
        } else {
            None
        }
    }
}

/// Visits every IOKit service matching `class_name` and invokes `f` with its properties `CFDictionary`.
///
/// # Parameters
///
/// - `class_name`: IOKit service class name to match (e.g., `"IOAccelerator"`, `"IOBlockStorageDriver"`).
/// - `f`: Callback invoked once per matched service with a borrowed `CFDictionaryRef` of its properties.
#[cfg(target_os = "macos")]
pub fn visit_matching_services<F>(class_name: &str, mut f: F)
where
    F: FnMut(CFDictionaryRef),
{
    let Ok(c_class) = CString::new(class_name) else {
        return;
    };
    unsafe {
        let matching = IOServiceMatching(c_class.as_ptr());
        if matching.is_null() {
            return;
        }
        // IOServiceGetMatchingServices consumes one reference to `matching`.
        let mut iter: io_iterator_t = 0;
        let kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &mut iter);
        if kr != KERN_SUCCESS {
            return;
        }
        // Wrap the iterator in an RAII guard so it is released on any exit path.
        let Some(iter_guard) = IoObject::new(iter) else {
            return;
        };
        // Iterate through every matched service, extracting and releasing its property dictionary per entry.
        loop {
            let entry = IOIteratorNext(iter_guard.raw());
            let Some(entry_guard) = IoObject::new(entry) else {
                break;
            };
            let mut props: CFMutableDictionaryRef = std::ptr::null_mut();
            let res = IORegistryEntryCreateCFProperties(
                entry_guard.raw(),
                &mut props,
                std::ptr::null(),
                0,
            );
            if res == KERN_SUCCESS && !props.is_null() {
                if let Some(owned) = CfOwned::new(props as CFTypeRef) {
                    f(owned.as_ptr());
                }
            }
        }
    }
}

/// Retrieves the IORegistry display name of an entry.
///
/// # Parameters
///
/// - `entry`: Valid `io_registry_entry_t` handle.
///
/// # Returns
///
/// The entry's UTF-8 name, or `"Unknown"` if the IOKit lookup fails.
#[cfg(target_os = "macos")]
pub fn entry_name(entry: io_registry_entry_t) -> String {
    // `io_name_t` is defined as a fixed 128-byte char buffer in IOKit headers.
    let mut buf = [0 as c_char; 128];
    let kr = unsafe { IORegistryEntryGetName(entry, buf.as_mut_ptr()) };
    if kr == KERN_SUCCESS {
        unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
    } else {
        "Unknown".to_string()
    }
}

/// Retrieves the IOKit class name of an entry.
///
/// # Parameters
///
/// - `entry`: Valid `io_registry_entry_t` handle.
///
/// # Returns
///
/// The entry's IOKit class name (e.g., `"AppleARMIODevice"`), or `"IOObject"` on fallback.
#[cfg(target_os = "macos")]
pub fn entry_class(entry: io_registry_entry_t) -> String {
    let cf = unsafe { IOObjectCopyClass(entry) };
    // Wrap the copied CFString in CfOwned so it is released immediately after conversion.
    if let Some(owned) = CfOwned::new(cf) {
        cf_string_to_rust(owned.as_ptr()).unwrap_or_else(|| "IOObject".to_string())
    } else {
        "IOObject".to_string()
    }
}

/// Retrieves the unique 64-bit IORegistry entry identifier for an entry.
///
/// # Parameters
///
/// - `entry`: Valid `io_registry_entry_t` handle.
///
/// # Returns
///
/// The kernel-assigned 64-bit registry entry ID, or `0` if the query fails.
#[cfg(target_os = "macos")]
pub fn entry_id(entry: io_registry_entry_t) -> u64 {
    let mut id: u64 = 0;
    let kr = unsafe { IORegistryEntryGetRegistryEntryID(entry, &mut id) };
    if kr == KERN_SUCCESS { id } else { 0 }
}

/// Formats a CoreFoundation value into a concise human-readable string (strings, numbers,
/// booleans, and printable ASCII/UTF-8 `CFData` such as `IODeviceTree` `compatible`/`model`).
///
/// # Parameters
///
/// - `cf`: Borrowed `CFTypeRef` property value to format.
///
/// # Returns
///
/// `Some(String)` containing the formatted display text, or `None` if the value is null,
/// empty, or an unsupported complex container type (such as nested dictionaries or arrays).
#[cfg(target_os = "macos")]
pub fn cf_value_to_display(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        let tid = CFGetTypeID(cf);
        if tid == CFStringGetTypeID() {
            let s = cf_string_to_rust(cf)?;
            if s.is_empty() {
                return None;
            }
            return Some(s);
        }
        if tid == CFNumberGetTypeID() {
            // Prefer exact integer formatting before falling back to 3-decimal float formatting.
            if let Some(v) = cf_number_to_i64(cf) {
                return Some(v.to_string());
            }
            if let Some(v) = cf_number_to_f64(cf) {
                return Some(format!("{v:.3}"));
            }
            return None;
        }
        if tid == CFBooleanGetTypeID() {
            return Some(if CFBooleanGetValue(cf) { "Yes" } else { "No" }.to_string());
        }
        if tid == CFDataGetTypeID() {
            let len = CFDataGetLength(cf);
            // Summarize oversized binary blobs by byte length rather than dumping raw bytes.
            if len <= 0 || len > 128 {
                return if len > 0 {
                    Some(format!("<{len} bytes>"))
                } else {
                    None
                };
            }
            let ptr = CFDataGetBytePtr(cf);
            if ptr.is_null() {
                return None;
            }
            let bytes = std::slice::from_raw_parts(ptr, len as usize);
            // Many IODeviceTree properties are NUL-separated ASCII strings (e.g. `compatible`).
            let parts: Vec<String> = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| {
                    if s.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                        String::from_utf8(s.to_vec()).ok()
                    } else {
                        None
                    }
                })
                .collect();
            if !parts.is_empty() && bytes.iter().all(|&b| b == 0 || (0x20..=0x7E).contains(&b)) {
                return Some(parts.join(", "));
            }
            // Render short binary blobs (<= 16 bytes, such as MAC/ID fields) in lowercase hex.
            if bytes.len() <= 16 {
                let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                return Some(format!("0x{}", hex.join("")));
            }
            return Some(format!("<{len} bytes>"));
        }
    }
    None
}

/// Extracts scalar and string properties from an IOKit registry entry as sorted `(key, value)` pairs.
///
/// # Parameters
///
/// - `entry`: Valid `io_registry_entry_t` handle to inspect.
/// - `max_props`: Maximum number of sorted property pairs to return.
///
/// # Returns
///
/// A vector of up to `max_props` `(key, display_value)` tuples sorted lexicographically by key.
#[cfg(target_os = "macos")]
pub fn entry_properties(entry: io_registry_entry_t, max_props: usize) -> Vec<(String, String)> {
    let mut props_ptr: CFMutableDictionaryRef = std::ptr::null_mut();
    let res = unsafe {
        IORegistryEntryCreateCFProperties(entry, &mut props_ptr, std::ptr::null(), 0)
    };
    if res != KERN_SUCCESS || props_ptr.is_null() {
        return Vec::new();
    }
    // Keep the property dictionary owned for the duration of key/value extraction.
    let Some(owned) = CfOwned::new(props_ptr as CFTypeRef) else {
        return Vec::new();
    };
    let dict = owned.as_ptr();
    let count = unsafe { CFDictionaryGetCount(dict) };
    if count <= 0 {
        return Vec::new();
    }
    // CFDictionaryGetKeysAndValues requires buffers sized to the full entry count.
    let n = (count as usize).min(256);
    let mut keys: Vec<CFTypeRef> = vec![std::ptr::null(); n];
    let mut vals: Vec<CFTypeRef> = vec![std::ptr::null(); n];
    if count as usize <= n {
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), vals.as_mut_ptr());
        }
    } else {
        let mut all_keys: Vec<CFTypeRef> = vec![std::ptr::null(); count as usize];
        let mut all_vals: Vec<CFTypeRef> = vec![std::ptr::null(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, all_keys.as_mut_ptr(), all_vals.as_mut_ptr());
        }
        keys = all_keys;
        vals = all_vals;
    }

    // Convert each displayable property into Rust strings, then sort and cap the output.
    let mut out = Vec::new();
    for (k, v) in keys.into_iter().zip(vals.into_iter()) {
        if let Some(key_str) = cf_string_to_rust(k) {
            if let Some(val_str) = cf_value_to_display(v) {
                out.push((key_str, val_str));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.truncate(max_props);
    out
}

/// Lists direct child IOKit entries of `entry` in the given IOKit `plane` (e.g., `"IOService"`,
/// `"IODeviceTree"`, `"IOUSB"`).
///
/// # Parameters
///
/// - `entry`: Parent `io_registry_entry_t` handle.
/// - `plane`: Name of the IORegistry plane to traverse.
///
/// # Returns
///
/// A vector of RAII-owned [`IoObject`] handles for every direct child in `plane`, or an
/// empty vector if the plane or iterator query fails.
#[cfg(target_os = "macos")]
pub fn entry_children(entry: io_registry_entry_t, plane: &str) -> Vec<IoObject> {
    let Ok(c_plane) = CString::new(plane) else {
        return Vec::new();
    };
    let mut iter: io_iterator_t = 0;
    let kr = unsafe { IORegistryEntryGetChildIterator(entry, c_plane.as_ptr(), &mut iter) };
    if kr != KERN_SUCCESS {
        return Vec::new();
    }
    // Guard the child iterator handle and drain all child entries into owned IoObjects.
    let Some(iter_guard) = IoObject::new(iter) else {
        return Vec::new();
    };
    let mut children = Vec::new();
    loop {
        let child = unsafe { IOIteratorNext(iter_guard.raw()) };
        let Some(child_obj) = IoObject::new(child) else {
            break;
        };
        children.push(child_obj);
    }
    children
}

/// Returns an owned handle to the root entry of the macOS IORegistry.
///
/// # Returns
///
/// `Some(IoObject)` wrapping the root entry, or `None` if `IORegistryGetRootEntry` fails.
#[cfg(target_os = "macos")]
pub fn root_entry() -> Option<IoObject> {
    let root = unsafe { IORegistryGetRootEntry(kIOMainPortDefault) };
    IoObject::new(root)
}

/// Collects owned [`IoObject`] handles for every registered IOKit service matching `class_name`.
///
/// # Parameters
///
/// - `class_name`: IOKit service class name to match (e.g., `"IOUSBHostDevice"`).
///
/// # Returns
///
/// A vector of RAII-owned [`IoObject`] handles for all matching services, or an empty vector
/// if none match or if the IOKit query fails.
#[cfg(target_os = "macos")]
pub fn matching_service_entries(class_name: &str) -> Vec<IoObject> {
    let Ok(c_class) = CString::new(class_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // Query matching services via IOKit and wrap both the iterator and yielded entries in IoObject guards.
    unsafe {
        let matching = IOServiceMatching(c_class.as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: io_iterator_t = 0;
        let kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &mut iter);
        if kr != KERN_SUCCESS {
            return out;
        }
        let Some(iter_guard) = IoObject::new(iter) else {
            return out;
        };
        loop {
            let entry = IOIteratorNext(iter_guard.raw());
            let Some(entry_guard) = IoObject::new(entry) else {
                break;
            };
            out.push(entry_guard);
        }
    }
    out
}
