require 'openssl'
require 'net/ssh/transport/kex/abstract5656'
require 'net/ssh/transport/kex/curve25519_sha256_loader'

module Net
  module SSH
    module Transport
      module Kex
        # A key-exchange service implementing the "sntrup761x25519-sha512"
        # post-quantum hybrid key-exchange algorithm, which OpenSSH 8.5 to 9.8
        # call "sntrup761x25519-sha512@openssh.com": Streamlined NTRU Prime
        # sntrup761 combined with X25519.
        # (defined in https://datatracker.ietf.org/doc/draft-ietf-sshm-ntruprime-ssh/)
        #
        # OpenSSL has no sntrup761, so it needs the net-ssh-ext gem.
        class Sntrup761X25519Sha512 < Abstract5656
          X25519 = "X25519"
          SNTRUP761_CIPHERTEXT_BYTES = 1039
          X25519_KEY_BYTES = 32

          Keys = Struct.new(:sntrup761, :x25519)

          # K is the SHA-512 of both shared secrets, which the exchange hash and
          # key derivation encode as a string, not an mpint like OpenSSL::BN#to_ssh
          SharedSecret = Struct.new(:bytes) do
            def to_ssh
              Net::SSH::Buffer.from(:string, bytes).to_s
            end
          end

          def self.supported?
            return false unless Curve25519Sha256Loader::LOADED

            require 'net/ssh/ext'
            defined?(Net::SSH::Ext::SNTRUP761) ? true : false
          rescue LoadError
            false
          end

          SUPPORTED = supported?

          def digester
            OpenSSL::Digest::SHA512
          end

          private

          def generate_key
            Keys.new(Net::SSH::Ext::SNTRUP761::KeyPair.generate, OpenSSL::PKey.generate_key(X25519))
          end

          ## string   C_INIT, the client's sntrup761 public key followed by its X25519 public key
          def ecdh_public_key_bytes
            ecdh.sntrup761.public_key + ecdh.x25519.raw_public_key
          end

          ## S_REPLY is the sntrup761 ciphertext followed by the server's X25519 public key
          def compute_shared_secret(server_reply)
            unless server_reply.bytesize == SNTRUP761_CIPHERTEXT_BYTES + X25519_KEY_BYTES
              raise Net::SSH::Exception, "invalid sntrup761x25519-sha512 server reply length #{server_reply.bytesize}"
            end

            ciphertext = server_reply.byteslice(0, SNTRUP761_CIPHERTEXT_BYTES)
            server_x25519 = OpenSSL::PKey.new_raw_public_key(X25519, server_reply.byteslice(SNTRUP761_CIPHERTEXT_BYTES, X25519_KEY_BYTES))

            SharedSecret.new(digester.digest(ecdh.sntrup761.decapsulate(ciphertext) + ecdh.x25519.derive(server_x25519)))
          end
        end
      end
    end
  end
end
