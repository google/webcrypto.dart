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
import 'package:pem/pem.dart';
import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a demo key and encode it as PEM.
  final keyPair = await RsassaPkcs1V15PrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );
  final pem = PemCodec(PemLabel.privateKey);
  final encoded = pem.encode(await keyPair.privateKey.exportPkcs8Key());

  // Decode the PEM block, then import the resulting PKCS #8 bytes.
  List<int> keyData = pem.decode(encoded);
  final privateKey = await RsassaPkcs1V15PrivateKey.importPkcs8Key(
    keyData,
    Hash.sha256,
  );

  // Export the key again (print it in same format as it was given).
  List<int> rawKeyData = await privateKey.exportPkcs8Key();
  print(pem.encode(rawKeyData));
}

// #endregion
