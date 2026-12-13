/*
 * Copyright 2026 Ada Morgan, John Regan and the libev-haproxy contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::entities::HaproxyOptionType;

/// Represents an option of any type other than [`Ssl`](HaproxyOptionType::Ssl), with its raw content.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DefaultHaproxyOption {
    option_type: HaproxyOptionType,
    content: Vec<u8>,
}

impl DefaultHaproxyOption {
    pub(crate) fn new(option_type: HaproxyOptionType, content: Vec<u8>) -> Self {
        Self {
            option_type,
            content,
        }
    }

    /// Returns the [`HaproxyOptionType`] of this option.
    pub fn option_type(&self) -> HaproxyOptionType {
        self.option_type
    }

    /// Returns the raw content of this option.
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}
