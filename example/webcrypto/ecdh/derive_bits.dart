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

// #region example
import 'dart:convert';
import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Alice generates a key-pair
  final kpA = await EcdhPrivateKey.generateKey(EllipticCurve.p256);

  // Bob generates a key-pair
  final kpB = await EcdhPrivateKey.generateKey(EllipticCurve.p256);

  // Alice can make a shared secret using Bob's public key
  final sharedSecretA = await kpA.privateKey.deriveBits(256, kpB.publicKey);

  // Bob can make the same shared secret using Alice's public key
  final sharedSecretB = await kpB.privateKey.deriveBits(256, kpA.publicKey);

  // Alice and Bob should have the same shared secret
  assert(base64.encode(sharedSecretA) == base64.encode(sharedSecretB));
}

// #endregion
