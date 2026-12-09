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

// #region example
import 'dart:convert';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  final wrappingKey = await AesGcmSecretKey.generateKey(128);
  final hmacKey = await HmacSecretKey.generateKey(Hash.sha256);

  final iv = Uint8List(12);
  fillRandomBytes(iv);

  final wrappedJwk = await wrappingKey.encryptBytes(
    utf8.encode(jsonEncode(await hmacKey.exportJsonWebKey())),
    iv,
  );

  final decryptedJwkJson =
      jsonDecode(utf8.decode(await wrappingKey.decryptBytes(wrappedJwk, iv)))
          as Map<String, dynamic>;

  final unwrappedKey = await HmacSecretKey.importJsonWebKey(
    decryptedJwkJson,
    Hash.sha256,
  );
  // #endregion example
  assert(
    base64Encode(await unwrappedKey.exportRawKey()) ==
        base64Encode(await hmacKey.exportRawKey()),
  );
  // #region example
}
// #endregion example
