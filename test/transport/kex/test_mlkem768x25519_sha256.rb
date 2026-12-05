require_relative '../../common'
require 'net/ssh/transport/kex/mlkem768x25519_sha256'

module Transport
  module Kex
    class TestMlkem768X25519Sha256 < NetSSHTest
      include Net::SSH::Transport::Constants

      def setup
        skip 'ML-KEM-768 is not available' unless Net::SSH::Transport::Kex::Mlkem768X25519Sha256::SUPPORTED
      end

      def test_exchange_keys_should_return_expected_results_when_successful
        result = exchange!
        assert_equal session_id, result[:session_id]
        assert_equal server_host_key.to_blob, result[:server_key].to_blob
        assert_equal shared_secret, result[:shared_secret].bytes
        assert_equal OpenSSL::Digest::SHA256, result[:hashing_algorithm]
      end

      def test_shared_secret_should_be_encoded_as_a_string
        assert_equal [32].pack("N") + shared_secret, exchange![:shared_secret].to_ssh
      end

      def test_client_init_should_be_mlkem_public_key_then_x25519_public_key
        exchange! do |client_init|
          assert_equal 1184 + 32, client_init.bytesize
        end
      end

      def test_exchange_keys_with_short_server_reply_should_raise_exception
        @server_reply = server_reply.byteslice(0, 1100)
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

      def exchange!
        connection.expect do |t, buffer|
          assert_equal KEXECDH_INIT, buffer.type
          client_init = buffer.read_string
          assert_equal client_public_keys, client_init
          yield client_init if block_given?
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
        @kex ||= Net::SSH::Transport::Kex::Mlkem768X25519Sha256.new(algorithms, connection, packet_data)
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
        kex.ecdh.mlkem.raw_public_key + kex.ecdh.x25519.raw_public_key
      end

      def server_host_key
        @server_host_key ||= OpenSSL::PKey::EC.generate('prime256v1')
      end

      def server_x25519
        @server_x25519 ||= OpenSSL::PKey.generate_key('X25519')
      end

      # What the server does with the client's keys: encapsulate to the ML-KEM
      # key and derive the X25519 secret
      def encapsulation
        @encapsulation ||= begin
          mlkem = OpenSSL::PKey.new_raw_public_key('ML-KEM-768', client_public_keys.byteslice(0, 1184))
          x25519 = OpenSSL::PKey.new_raw_public_key('X25519', client_public_keys.byteslice(1184, 32))
          ciphertext, mlkem_secret = mlkem.encapsulate
          [ciphertext, mlkem_secret + server_x25519.derive(x25519)]
        end
      end

      def server_reply
        @server_reply ||= encapsulation[0] + server_x25519.raw_public_key
      end

      def shared_secret
        OpenSSL::Digest::SHA256.digest(encapsulation[1])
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
          OpenSSL::Digest::SHA256.digest(buffer.to_s)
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
