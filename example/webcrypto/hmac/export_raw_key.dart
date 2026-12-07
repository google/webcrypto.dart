// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// ignore_for_file: avoid_print

// #region example
import 'dart:convert' show base64;

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a new random HMAC secret key.
  final key = await HmacSecretKey.generateKey(Hash.sha256);

  // Extract the secret key.
  final secretBytes = await key.exportRawKey();

  // Print the key as base64
  print(base64.encode(secretBytes));

  // If we wanted to we could import the key as follows:
  // key = await HmacSecretKey.importRawKey(secretBytes, Hash.sha256);
}

// #endregion
