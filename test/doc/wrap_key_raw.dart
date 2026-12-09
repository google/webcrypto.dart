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
import 'dart:convert' show base64Encode;
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  final wrappingKey = await AesGcmSecretKey.importRawKey(
    Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
  );
  final hmacKey = await HmacSecretKey.importRawKey(
    Uint8List.fromList(List<int>.generate(32, (i) => 0x80 + i)),
    Hash.sha256,
  );
  final iv = Uint8List.fromList(List<int>.generate(12, (i) => 0x20 + i));
  final additionalData = Uint8List.fromList(
    List<int>.generate(8, (i) => 0x40 + i),
  );

  const jsWrappedHex = '<paste output from JavaScript>';

  final wrappedKey = await wrappingKey.encryptBytes(
    await hmacKey.exportRawKey(),
    iv,
    additionalData: additionalData,
  );
  final dartWrappedHex = wrappedKey
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();

  final unwrappedRaw = await wrappingKey.decryptBytes(
    wrappedKey,
    iv,
    additionalData: additionalData,
  );

  // #endregion example
  assert(
    base64Encode(unwrappedRaw) == base64Encode(await hmacKey.exportRawKey()),
  );
  // #region example
  print('DART_WRAPPED_HEX = $dartWrappedHex');
  print('JS_WRAPPED_HEX   = $jsWrappedHex');
  print(
    'DART_WRAPPED_HEX == JS_WRAPPED_HEX: ${dartWrappedHex == jsWrappedHex}',
  );
  print(
    'UNWRAPPED_RAW_OK = ${base64Encode(unwrappedRaw) == base64Encode(await hmacKey.exportRawKey())}',
  );
}
// #endregion example
