require_relative '../../common'
require 'net/ssh/transport/kex/curve25519_sha256_loader'
require 'net/ssh/transport/kex/mlkem768_x25519_sha256_loader'
require 'base64'
require 'securerandom'

module Transport
  module Kex
    # Runs the exchange with a stand-in KEM, so the hybrid framing is tested even without an ML-KEM backend.
    class TestMLKEM768X25519Sha256 < NetSSHTest
      include Net::SSH::Transport::Constants

      Algorithms = Struct.new(:host_key, :host_key_format)

      module FakeKEM
        def self.load!; end

        KeyPair = Struct.new(:public_key) do
          def decapsulate(ciphertext)
            OpenSSL::Digest.digest('SHA256', public_key + ciphertext)
          end
        end

        def self.generate_key
          KeyPair.new(SecureRandom.random_bytes(1184))
        end

        def self.encapsulate(public_key)
          ciphertext = SecureRandom.random_bytes(1088)
          [ciphertext, OpenSSL::Digest.digest('SHA256', public_key + ciphertext)]
        end
      end

      def setup
        skip 'X25519 is not available' unless Net::SSH::Transport::Kex::Curve25519Sha256Loader::LOADED
        require 'net/ssh/transport/kex/mlkem768_x25519_sha256'

        @saved_backend = subject.backend
        subject.backend = backend
      end

      def teardown
        subject.backend = @saved_backend if defined?(@saved_backend)
      end

      def test_exchange_keys_should_return_expected_results_when_successful
        result = exchange!
        assert_equal session_id, result[:session_id]
        assert_equal server_host_key.to_blob, result[:server_key].to_blob
        assert_equal shared_secret, result[:shared_secret]
        assert_equal digester, result[:hashing_algorithm]
      end

      def test_shared_secret_is_string_encoded_sha256_of_both_secrets
        exchange!
        assert_equal [32].pack('N') + digester.digest(@mlkem_secret + @x25519_secret), shared_secret.to_ssh
      end

      def test_client_sends_mlkem_public_key_followed_by_x25519_public_key
        exchange!
        assert_equal 1184 + 32, @client_blob.bytesize
      end

      def test_exchange_keys_with_unverifiable_host_should_raise_exception
        connection.verifier { false }
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      def test_exchange_keys_with_signature_key_type_mismatch_should_raise_exception
        assert_raises(Net::SSH::Exception) { exchange! key_type: 'ssh-dss' }
      end

      def test_exchange_keys_when_server_signature_could_not_be_verified_should_raise_exception
        @signature = '1234567890'
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      def test_exchange_keys_with_truncated_server_reply_should_raise_exception
        @server_blob = 'too short'
        assert_raises(Net::SSH::Exception) { exchange! signature: 'ignored' }
      end

      def test_exchange_keys_should_pass_expected_parameters_to_host_key_verifier
        verified = false
        connection.verifier do |data|
          verified = true
          blob = b(:key, data[:key]).to_s
          assert_equal server_host_key.to_blob, data[:key].to_blob
          assert_equal blob, data[:key_blob]
          assert_equal "SHA256:#{Base64.encode64(OpenSSL::Digest.digest('SHA256', blob)).chomp.gsub(/=+\z/, '')}", data[:fingerprint]
          assert_equal connection, data[:session]
          true
        end

        assert_nothing_raised { exchange! }
        assert verified
      end

      private

      def backend
        FakeKEM
      end

      def subject
        Net::SSH::Transport::Kex::MLKEM768X25519Sha256
      end

      def digester
        OpenSSL::Digest::SHA256
      end

      def exchange!(options = {})
        connection.expect do |t, buffer|
          assert_equal KEXECDH_INIT, buffer.type
          @client_blob = buffer.read_string
          build_server_reply unless @server_blob
          t.return(KEXECDH_REPLY,
                   :string, b(:key, server_host_key),
                   :string, @server_blob,
                   :string, b(:string, options[:key_type] || 'ecdsa-sha2-nistp256',
                              :string, options[:signature] || signature))
          connection.expect do |t2, buffer2|
            assert_equal NEWKEYS, buffer2.type
            t2.return(NEWKEYS)
          end
        end
        kex.exchange_keys
      end

      def build_server_reply
        client_mlkem = @client_blob.byteslice(0, 1184)
        client_x25519 = OpenSSL::PKey.new_raw_public_key('X25519', @client_blob.byteslice(1184, 32))
        ciphertext, @mlkem_secret = backend.encapsulate(client_mlkem)
        server_x25519 = OpenSSL::PKey.generate_key('X25519')
        @x25519_secret = server_x25519.derive(client_x25519)
        @server_blob = ciphertext + server_x25519.raw_public_key
      end

      def shared_secret
        subject::StringEncodedSharedSecret.new(b(:string, digester.digest(@mlkem_secret + @x25519_secret)).to_s)
      end

      def session_id
        @session_id ||= digester.digest(
          b(:string, packet_data[:client_version_string],
            :string, packet_data[:server_version_string],
            :string, packet_data[:client_algorithm_packet],
            :string, packet_data[:server_algorithm_packet],
            :string, b(:key, server_host_key),
            :string, @client_blob,
            :string, @server_blob,
            :raw, shared_secret.to_ssh).to_s
        )
      end

      def signature
        @signature ||= server_host_key.ssh_do_sign(session_id)
      end

      def kex
        @kex ||= subject.new(algorithms, connection, packet_data)
      end

      def algorithms
        @algorithms ||= Algorithms.new('ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp256')
      end

      def connection
        @connection ||= MockTransport.new
      end

      def server_host_key
        @server_host_key ||= OpenSSL::PKey::EC.generate('prime256v1')
      end

      def packet_data
        @packet_data ||= { client_version_string: 'client version string',
                           server_version_string: 'server version string',
                           server_algorithm_packet: 'server algorithm packet',
                           client_algorithm_packet: 'client algorithm packet' }
      end

      def b(*args)
        Net::SSH::Buffer.from(*args)
      end
    end

    class TestMLKEM768X25519Sha256WithLoadedBackend < TestMLKEM768X25519Sha256
      def setup
        loader = Net::SSH::Transport::Kex::MLKEM768X25519Sha256Loader
        skip "no ML-KEM-768 backend: #{loader::ERROR&.message}" unless loader::LOADED
        super
      end

      private

      def backend
        Net::SSH::Transport::Kex::MLKEM768X25519Sha256Loader::LOADED && Net::SSH::Transport::Kex::MLKEM768X25519Sha256.backend
      end
    end

    class TestMLKEM768X25519Sha256BackendSelection < NetSSHTest
      def setup
        skip 'X25519 is not available' unless Net::SSH::Transport::Kex::Curve25519Sha256Loader::LOADED
        require 'net/ssh/transport/kex/mlkem768_x25519_sha256'
        @saved_backend = subject.backend
      end

      def teardown
        subject.backend = @saved_backend if defined?(@saved_backend)
      end

      def test_picks_first_working_backend
        broken = Module.new do
          def self.load!
            raise LoadError, 'cannot load such file -- net/ssh/ext'
          end
        end
        with_backends(broken, TestMLKEM768X25519Sha256::FakeKEM) do
          subject.ensure_supported!
          assert_equal TestMLKEM768X25519Sha256::FakeKEM, subject.backend
        end
      end

      def test_raises_unsupported_when_no_backend_works
        wrong_sizes = Module.new do
          def self.load!; end

          def self.generate_key
            Struct.new(:public_key).new('x' * 10)
          end

          def self.encapsulate(_)
            ['ct', 'ss']
          end
        end
        with_backends(wrong_sizes) do
          error = assert_raises(subject::UnsupportedError) { subject.ensure_supported! }
          assert_match(/no ML-KEM-768 backend/, error.message)
        end
      end

      def test_openssl_backend_reports_missing_kem_support
        skip 'openssl gem has KEM support' if OpenSSL::PKey::PKey.method_defined?(:encapsulate)
        assert_raises(subject::UnsupportedError) { subject::OpenSSLBackend.load! }
      end

      private

      def subject
        Net::SSH::Transport::Kex::MLKEM768X25519Sha256
      end

      def with_backends(*backends)
        original = subject::BACKENDS
        subject.send(:remove_const, :BACKENDS)
        subject.const_set(:BACKENDS, backends.freeze)
        yield
      ensure
        subject.send(:remove_const, :BACKENDS)
        subject.const_set(:BACKENDS, original)
      end
    end
  end
end
