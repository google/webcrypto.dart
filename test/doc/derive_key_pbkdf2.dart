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
import 'dart:convert';

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  final password = utf8.encode('correct horse battery staple');
  final salt = utf8.encode('demo-salt');
  const iterations = 100000;
  const referenceHex =
      '44ca28d53395e39b8ecc67e6449f002a5239b4f86023ee54d76a1da28510f388';

  // Import password
  final pbk = await Pbkdf2SecretKey.importRawKey(password);

  // **deriveBits** (256 bits) then import as AES-GCM key
  final bits = await pbk.deriveBits(256, Hash.sha256, salt, iterations);

  final aesKey = await AesGcmSecretKey.importRawKey(bits);

  // Export raw bytes and print hex
  final raw = await aesKey.exportRawKey();
  final hex = raw.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  assert(hex == referenceHex); // #hide
  print('DART_HEX      = $hex');
  print('REFERENCE_HEX = $referenceHex');
  print('DART_HEX == REFERENCE_HEX: ${hex == referenceHex}');
}
// #endregion example
