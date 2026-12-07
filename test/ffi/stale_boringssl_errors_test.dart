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

@TestOn('vm')
library;

import 'dart:async';
import 'dart:ffi' as ffi;
import 'dart:typed_data';

import 'package:boring/boring.dart' as ssl;
import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

/// Leaves an `EC_R_UNKNOWN_GROUP` error on BoringSSL's error queue, like
/// another package using package:boring on this thread might.
void _leaveStaleError() {
  ssl.ERR_clear_error();
  expect(ssl.EC_KEY_new_by_curve_name(-1), equals(ffi.nullptr));
  expect(ssl.ERR_peek_error(), isNot(0));
}

void main() {
  tearDown(ssl.ERR_clear_error);

  test('errors left by other code are not reported for RSA imports', () async {
    _leaveStaleError();
    await expectLater(
      RsaOaepPrivateKey.importPkcs8Key([1, 2, 3], Hash.sha256),
      throwsA(
        isA<FormatException>().having(
          (e) => e.message,
          'message',
          allOf(contains('DECODE_ERROR'), isNot(contains('UNKNOWN_GROUP'))),
        ),
      ),
    );
    expect(ssl.ERR_peek_error(), equals(0));
  });

  test('errors left by other code are not reported for EC imports', () async {
    _leaveStaleError();
    await expectLater(
      EcdhPublicKey.importSpkiKey([1, 2, 3], EllipticCurve.p256),
      throwsA(
        isA<FormatException>().having(
          (e) => e.message,
          'message',
          allOf(contains('DECODE_ERROR'), isNot(contains('UNKNOWN_GROUP'))),
        ),
      ),
    );
    expect(ssl.ERR_peek_error(), equals(0));
  });

  test(
    'errors left by other code are not reported for OperationError failures',
    () async {
      final key = await AesGcmSecretKey.importRawKey(Uint8List(16));
      _leaveStaleError();
      await expectLater(
        key.decryptBytes(Uint8List(32), Uint8List(12)),
        throwsA(
          isA<OperationError>().having(
            (e) => e.toString(),
            'toString()',
            isNot(contains('UNKNOWN_GROUP')),
          ),
        ),
      );
      expect(ssl.ERR_peek_error(), equals(0));
    },
  );

  test(
    'errors left while an AES-CBC stream is open are not reported on final',
    () async {
      final key = await AesCbcSecretKey.importRawKey(Uint8List(16));
      final controller = StreamController<List<int>>();
      final decrypted = key
          .decryptStream(controller.stream, Uint8List(16))
          .toList();
      final expectation = expectLater(
        decrypted,
        throwsA(
          isA<OperationError>().having(
            (e) => e.toString(),
            'toString()',
            allOf(contains('BAD_DECRYPT'), isNot(contains('UNKNOWN_GROUP'))),
          ),
        ),
      );

      controller.add(Uint8List(16));
      await Future<void>.delayed(Duration.zero);
      _leaveStaleError();
      await controller.close();
      await expectation;
      expect(ssl.ERR_peek_error(), equals(0));
    },
  );

  test(
    'errors left while a signing stream is open are not reported on final',
    () async {
      final pair = await RsaPssPrivateKey.generateKey(
        1024,
        BigInt.from(65537),
        Hash.sha256,
      );
      final controller = StreamController<List<int>>();
      // Salt length larger than the 1024-bit modulus fails in
      // EVP_DigestSignFinal after the stream closes.
      final signed = pair.privateKey.signStream(controller.stream, 1000);
      final expectation = expectLater(
        signed,
        throwsA(
          isA<OperationError>().having(
            (e) => e.toString(),
            'toString()',
            isNot(contains('UNKNOWN_GROUP')),
          ),
        ),
      );

      controller.add([1, 2, 3]);
      await Future<void>.delayed(Duration.zero);
      _leaveStaleError();
      await controller.close();
      await expectation;
      expect(ssl.ERR_peek_error(), equals(0));
    },
  );
}
