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
import 'dart:convert' show jsonDecode, jsonEncode;

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // JSON Web Key as a string containing JSON.
  final jwk =
      '{"kty": "oct", "alg": "HS256", "k": "s3cr3tK3yForW3bCrypt0Ex4mpl3s0123456789abcA"}';

  // Import secret key from decoded JSON.
  final key = await HmacSecretKey.importJsonWebKey(
    jsonDecode(jwk),
    Hash.sha256, // Must match the hash used the JWK key "alg"
  );

  // Export the key (print it in same format as it was given).
  Map<String, dynamic> keyData = await key.exportJsonWebKey();
  print(jsonEncode(keyData));
}

// #endregion
