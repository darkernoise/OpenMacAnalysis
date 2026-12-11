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

//! Cargo build script for OpenMacAnalysis.
//!
//! Instructs `rustc` to link the native macOS frameworks required by the
//! telemetry collectors (`IOKit`, `CoreFoundation`, `CoreWLAN`, `Foundation`,
//! and the Objective-C runtime `libobjc`).

/// Emits Cargo linker directives required to link native macOS system frameworks.
fn main() {
    // Link macOS frameworks and the Objective-C runtime only when targeting macOS:
    // - IOKit & CoreFoundation: hardware registry, GPU, and block storage telemetry.
    // - CoreWLAN, Foundation & libobjc: Wi-Fi PHY/radio telemetry via Objective-C FFI.
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=CoreWLAN");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=dylib=objc");
    }
}
