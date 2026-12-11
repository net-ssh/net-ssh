require_relative '../../common'
require 'net/ssh/transport/kex/sntrup761x25519_sha512'

module Transport
  module Kex
    class TestSntrup761X25519Sha512 < NetSSHTest
      include Net::SSH::Transport::Constants

      def setup
        skip 'net-ssh-ext with sntrup761 is not installed' unless subject::SUPPORTED
      end

      def test_exchange_keys_should_return_expected_results_when_successful
        result = exchange!
        assert_equal session_id, result[:session_id]
        assert_equal server_host_key.to_blob, result[:server_key].to_blob
        assert_equal shared_secret, result[:shared_secret].bytes
        assert_equal OpenSSL::Digest::SHA512, result[:hashing_algorithm]
      end

      def test_shared_secret_should_be_encoded_as_a_string
        assert_equal [64].pack("N") + shared_secret, exchange![:shared_secret].to_ssh
      end

      def test_exchange_keys_with_short_server_reply_should_raise_exception
        @server_reply = server_reply.byteslice(0, 1050)
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      def test_exchange_keys_with_unverifiable_host_should_raise_exception
        connection.verifier { false }
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      def test_exchange_keys_when_server_signature_could_not_be_verified_should_raise_exception
        @signature = '1234567890'
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      private

      def subject
        Net::SSH::Transport::Kex::Sntrup761X25519Sha512
      end

      def exchange!
        connection.expect do |t, buffer|
          assert_equal KEXECDH_INIT, buffer.type
          assert_equal client_public_keys, buffer.read_string
          t.return(KEXECDH_REPLY,
                   :string, b(:key, server_host_key),
                   :string, server_reply,
                   :string, b(:string, 'ecdsa-sha2-nistp256', :string, signature))
          connection.expect do |t2, buffer2|
            assert_equal NEWKEYS, buffer2.type
            t2.return(NEWKEYS)
          end
        end
        kex.exchange_keys
      end

      def kex
        @kex ||= subject.new(algorithms, connection, packet_data)
      end

      def algorithms
        @algorithms ||= Struct.new(:host_key, :host_key_format).new('ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp256')
      end

      def connection
        @connection ||= MockTransport.new
      end

      def packet_data
        { client_version_string: 'client version string',
          server_version_string: 'server version string',
          server_algorithm_packet: 'server algorithm packet',
          client_algorithm_packet: 'client algorithm packet' }
      end

      def client_public_keys
        kex.ecdh.sntrup761.public_key + kex.ecdh.x25519.raw_public_key
      end

      def server_host_key
        @server_host_key ||= OpenSSL::PKey::EC.generate('prime256v1')
      end

      def server_x25519
        @server_x25519 ||= OpenSSL::PKey.generate_key('X25519')
      end

      # What the server does with the client's keys: encapsulate to the
      # sntrup761 key and derive the X25519 secret
      def encapsulation
        @encapsulation ||= begin
          public_key_bytes = Net::SSH::Ext::SNTRUP761::PUBLIC_KEY_BYTES
          x25519 = OpenSSL::PKey.new_raw_public_key('X25519', client_public_keys.byteslice(public_key_bytes, 32))
          ciphertext, sntrup761_secret = Net::SSH::Ext::SNTRUP761.encapsulate(client_public_keys.byteslice(0, public_key_bytes))
          [ciphertext, sntrup761_secret + server_x25519.derive(x25519)]
        end
      end

      def server_reply
        @server_reply ||= encapsulation[0] + server_x25519.raw_public_key
      end

      def shared_secret
        OpenSSL::Digest::SHA512.digest(encapsulation[1])
      end

      def session_id
        @session_id ||= begin
          buffer = b(:string, packet_data[:client_version_string],
                     :string, packet_data[:server_version_string],
                     :string, packet_data[:client_algorithm_packet],
                     :string, packet_data[:server_algorithm_packet],
                     :string, b(:key, server_host_key),
                     :string, client_public_keys,
                     :string, server_reply,
                     :string, shared_secret)
          OpenSSL::Digest::SHA512.digest(buffer.to_s)
        end
      end

      def signature
        @signature ||= server_host_key.ssh_do_sign(session_id)
      end

      def b(*args)
        Net::SSH::Buffer.from(*args)
      end
    end
  end
end
