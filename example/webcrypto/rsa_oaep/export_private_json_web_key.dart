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
import 'dart:convert' show jsonEncode;

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a key-pair.
  final keyPair = await RsaOaepPrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );

  // Export the private key.
  final jwk = await keyPair.privateKey.exportJsonWebKey();

  // The Map returned by `exportJsonWebKey()` can be converted to JSON with
  // `jsonEncode` from `dart:convert`, this will print something like:
  // {"kty": "RSA", "alg": "RSA-OAEP-256", ...}
  print(jsonEncode(jwk));
}

// #endregion
