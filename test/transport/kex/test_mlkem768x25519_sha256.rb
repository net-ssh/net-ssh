require_relative '../../common'
require 'net/ssh/transport/kex/mlkem768x25519_sha256'
require 'securerandom'

module Transport
  module Kex
    class TestMlkem768X25519Sha256 < NetSSHTest
      include Net::SSH::Transport::Constants

      def setup
        skip 'ML-KEM-768 is not available in the openssl gem' unless subject.openssl_supported?
        use_mlkem_key_generator subject.method(:generate_openssl_mlkem_key)
      end

      def teardown
        subject.mlkem_key_generator = @saved_mlkem_key_generator if defined?(@saved_mlkem_key_generator)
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

      def subject
        Net::SSH::Transport::Kex::Mlkem768X25519Sha256
      end

      def use_mlkem_key_generator(generator)
        @saved_mlkem_key_generator = subject.mlkem_key_generator
        subject.mlkem_key_generator = generator
      end

      # What the server does with the client's ML-KEM-768 public key
      def encapsulate(public_key)
        OpenSSL::PKey.new_raw_public_key('ML-KEM-768', public_key).encapsulate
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
          x25519 = OpenSSL::PKey.new_raw_public_key('X25519', client_public_keys.byteslice(1184, 32))
          ciphertext, mlkem_secret = encapsulate(client_public_keys.byteslice(0, 1184))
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

    class TestMlkem768X25519Sha256WithNetSSHExt < TestMlkem768X25519Sha256
      def setup
        skip 'net-ssh-ext is not installed' unless subject.net_ssh_ext_supported?
        use_mlkem_key_generator subject::NetSSHExtKey.method(:generate)
      end

      private

      def encapsulate(public_key)
        Net::SSH::Ext::MLKEM768.encapsulate(public_key)
      end
    end

    # Runs the exchange with a stand-in KEM, so the hybrid framing is tested without any ML-KEM-768 backend
    class TestMlkem768X25519Sha256WithStandInKEM < TestMlkem768X25519Sha256
      StandInKey = Struct.new(:raw_public_key) do
        def decapsulate(ciphertext)
          OpenSSL::Digest::SHA256.digest(raw_public_key + ciphertext)
        end
      end

      def setup
        skip 'X25519 is not available' unless Net::SSH::Transport::Kex::Curve25519Sha256Loader::LOADED
        use_mlkem_key_generator -> { StandInKey.new(SecureRandom.random_bytes(1184)) }
      end

      private

      def encapsulate(public_key)
        ciphertext = SecureRandom.random_bytes(1088)
        [ciphertext, StandInKey.new(public_key).decapsulate(ciphertext)]
      end
    end
  end
end
