// Copyright 2020 Google LLC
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

// Public JSON Web Key data.
final jwk = {
  'kty': 'EC',
  'crv': 'P-256',
  'x': 'kgR_PqO07L8sZOBbw6rvv7O_f7clqDeiE3WnMkb5EoI',
  'y': 'djI-XqCqSyO9GFk_QT_stROMCAROIvU8KOORBgQUemE',
};

Future<void> main() async {
  // Import the public key from the decoded JSON.
  final publicKey = await EcdhPublicKey.importJsonWebKey(
    jwk,
    EllipticCurve.p256,
  );

  // Export the public key as a JSON Web Key.
  final exportedPublicKey = await publicKey.exportJsonWebKey();

  // The Map returned by `exportJsonWebKey()` can be converted to JSON with
  // `jsonEncode` from `dart:convert`.
  print(jsonEncode(exportedPublicKey));
}

// #endregion
