import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:test/test.dart';

class Channel implements SSHChannel {
  final incoming = StreamController<SSHChannelData>();
  final sent = <Uint8List>[];
  @override
  Stream<SSHChannelData> get stream => incoming.stream;
  @override
  void addData(Uint8List data, {int? type}) => sent.add(data);
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  for (final fragmented in [false, true]) {
    test(
      'binary extension version handshake, fragmented=$fragmented',
      () async {
        final channel = Channel();
        final client = SftpClient(channel);
        final payload = SSHMessageWriter();
        payload.writeUint8(2);
        payload.writeUint32(3);
        payload.writeUtf8('acl-supported');
        payload.writeString(Uint8List.fromList([255, 255, 255, 255]));
        payload.writeUtf8('fsync@openssh.com');
        payload.writeUtf8('1');
        final bytes = payload.takeBytes();
        final frame = SSHMessageWriter();
        frame.writeUint32(bytes.length);
        frame.writeBytes(bytes);
        final packet = frame.takeBytes();
        if (fragmented) {
          for (final byte in packet) {
            channel.incoming.add(SSHChannelData(Uint8List.fromList([byte])));
          }
        } else {
          channel.incoming.add(SSHChannelData(packet));
        }
        final result = await client.handshake.timeout(
          const Duration(seconds: 1),
        );
        if (result.version != 3 ||
            result.extensions['fsync@openssh.com'] != '1') {
          throw StateError('Version or ASCII extension was corrupted');
        }
        client.close();
        await channel.incoming.close();
      },
    );
  }
}
