require_relative '../../common'
require 'transport/kex/test_curve25519_sha256'
require 'net/ssh/authentication/mldsa44_ed25519'

module Transport
  module Kex
    # Runs the curve25519-sha256 key exchange tests with an ssh-mldsa44-ed25519 host key.
    class TestMLDSA44Ed25519HostKey < TestCurve25519Sha256
      def setup
        skip 'ML-DSA-44/Ed25519 is not available' unless Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED

        super
      end

      def test_exchange_keys_with_tampered_signature_should_raise_exception
        @signature = signature.dup
        @signature.setbyte(-1, @signature.getbyte(-1) ^ 1)
        assert_raises(Net::SSH::Exception) { exchange! }
      end

      private

      def key_type
        'ssh-mldsa44-ed25519'
      end

      def algorithms(options = {})
        @algorithms ||= stub('algorithms', host_key: options[:server_host_key] || key_type, host_key_format: options[:server_host_key] || key_type)
      end

      def server_host_key
        @server_host_key ||= Net::SSH::Authentication::MLDSA44Ed25519::PrivKey.new("\x01" * 64)
      end
    end
  end
end
