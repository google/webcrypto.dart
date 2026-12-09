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
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

const baseHex =
    '30559b92b401b02f9e5b0cfed5e4e6dc9e3e551f93b29f04cd27baa2d055c835';
const jsHex =
    '80eaada1ce52bb265c1796155e50dd05deafc959f389a87a9fe139f12bcc0e1f';

Uint8List hexToBytes(String h) => Uint8List.fromList(
  List.generate(
    h.length ~/ 2,
    (i) => int.parse(h.substring(i * 2, i * 2 + 2), radix: 16),
  ),
);

Future<void> main() async {
  final hkdfBase = await HkdfSecretKey.importRawKey(hexToBytes(baseHex));

  final derivedBits = await hkdfBase.deriveBits(
    256,
    Hash.sha256,
    utf8.encode('hkdf-salt'),
    utf8.encode('context'),
  );

  final dartKey = await AesGcmSecretKey.importRawKey(derivedBits);
  final dartHex = (await dartKey.exportRawKey())
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();

  assert(dartHex == jsHex); // #hide
  print('DART_AES_HEX = $dartHex');
  print('JS_AES_HEX   = $jsHex');
  print('DART_AES_HEX == JS_AES_HEX: ${dartHex == jsHex}');
}
// #endregion example
