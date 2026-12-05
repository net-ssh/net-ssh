require 'openssl'
require 'net/ssh/transport/kex/abstract5656'

module Net
  module SSH
    module Transport
      module Kex
        # A key-exchange service implementing the "mlkem768x25519-sha256"
        # post-quantum hybrid key-exchange algorithm: ML-KEM-768 combined with
        # X25519. (defined in https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/)
        #
        # Needs OpenSSL 3.5 or later and an openssl gem with
        # OpenSSL::PKey::PKey#decapsulate.
        class Mlkem768X25519Sha256 < Abstract5656
          MLKEM = "ML-KEM-768"
          X25519 = "X25519"
          MLKEM_CIPHERTEXT_BYTES = 1088
          X25519_KEY_BYTES = 32

          Keys = Struct.new(:mlkem, :x25519)

          # K is the SHA-256 of both shared secrets, which the exchange hash and
          # key derivation encode as a string, not an mpint like OpenSSL::BN#to_ssh
          SharedSecret = Struct.new(:bytes) do
            def to_ssh
              Net::SSH::Buffer.from(:string, bytes).to_s
            end
          end

          def self.supported?
            OpenSSL::PKey::PKey.method_defined?(:decapsulate) &&
              OpenSSL::PKey.respond_to?(:new_raw_public_key) &&
              OpenSSL::PKey.generate_key(MLKEM).is_a?(OpenSSL::PKey::PKey)
          rescue OpenSSL::PKey::PKeyError
            false
          end

          SUPPORTED = supported?

          def digester
            OpenSSL::Digest::SHA256
          end

          private

          def generate_key
            Keys.new(OpenSSL::PKey.generate_key(MLKEM), OpenSSL::PKey.generate_key(X25519))
          end

          ## string   C_INIT, the client's ML-KEM-768 public key followed by its X25519 public key
          def ecdh_public_key_bytes
            ecdh.mlkem.raw_public_key + ecdh.x25519.raw_public_key
          end

          ## S_REPLY is the ML-KEM-768 ciphertext followed by the server's X25519 public key
          def compute_shared_secret(server_reply)
            unless server_reply.bytesize == MLKEM_CIPHERTEXT_BYTES + X25519_KEY_BYTES
              raise Net::SSH::Exception, "invalid mlkem768x25519-sha256 server reply length #{server_reply.bytesize}"
            end

            reply = server_reply.b
            ciphertext = reply.byteslice(0, MLKEM_CIPHERTEXT_BYTES)
            server_x25519 = OpenSSL::PKey.new_raw_public_key(X25519, reply.byteslice(MLKEM_CIPHERTEXT_BYTES, X25519_KEY_BYTES))

            SharedSecret.new(digester.digest(ecdh.mlkem.decapsulate(ciphertext) + ecdh.x25519.derive(server_x25519)))
          end
        end
      end
    end
  end
end
