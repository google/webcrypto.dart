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
import 'package:webcrypto/webcrypto.dart';

Map<String, dynamic> alicePrivJwk = {
  'crv': 'P-256',
  'd': 'Aeps684VtTRxdFbkWPbFkJUYDVm2Pp7XbKK2hQhen74',
  'ext': true,
  'key_ops': ['deriveKey'],
  'kty': 'EC',
  'x': '6ksgNbR_n_70qGAB-Kzd4i9CltSSz0oRb0SSQGQzVY0',
  'y': 'bk6dSGfXMWRHHbgzVXGyheh4TzlCK8G-VO_HZmmAhLA',
};
Map<String, dynamic> bobPubJwk = {
  'crv': 'P-256',
  'ext': true,
  'key_ops': [],
  'kty': 'EC',
  'x': '7-W_ZOpHESDmNLOTuKgl_xFMCPStgj8H3gCglGmaukQ',
  'y': 'Eq8HBiXqvJdWpirK3BRFaCXTHFTGQ04ruGa7Wdli4NE',
};
const jsSharedHex =
    '4e10635123e6365db75890a89a67017e616bf3ea899b549670d56f20a45c8f69';

Future<void> main() async {
  final alicePriv = await EcdhPrivateKey.importJsonWebKey(
    alicePrivJwk,
    EllipticCurve.p256,
  );
  final bobPub = await EcdhPublicKey.importJsonWebKey(
    bobPubJwk,
    EllipticCurve.p256,
  );

  final bits = await alicePriv.deriveBits(256, bobPub);
  final dartKey = await AesGcmSecretKey.importRawKey(bits);

  final dartHex = (await dartKey.exportRawKey())
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();

  assert(dartHex == jsSharedHex); // #hide
  print('DART_SHARED_HEX = $dartHex');
  print('JS_SHARED_HEX   = $jsSharedHex');
  print('DART_SHARED_HEX == JS_SHARED_HEX: ${dartHex == jsSharedHex}');
}
// #endregion example
