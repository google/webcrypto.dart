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
import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a key pair.
  final keyPair = await EcdhPrivateKey.generateKey(EllipticCurve.p256);

  // Export the public key as SPKI.
  final spkiPublicKey = await keyPair.publicKey.exportSpkiKey();

  // Import the SPKI key back as an EcdhPublicKey.
  final publicKey = await EcdhPublicKey.importSpkiKey(
    spkiPublicKey,
    EllipticCurve.p256,
  );
  print(await publicKey.exportSpkiKey());
}

// #endregion
