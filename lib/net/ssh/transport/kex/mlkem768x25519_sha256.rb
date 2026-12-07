require 'openssl'
require 'net/ssh/ext_loader'
require 'net/ssh/transport/kex/abstract5656'
require 'net/ssh/transport/kex/curve25519_sha256_loader'

module Net
  module SSH
    module Transport
      module Kex
        # A key-exchange service implementing the "mlkem768x25519-sha256"
        # post-quantum hybrid key-exchange algorithm: ML-KEM-768 combined with
        # X25519. (defined in https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/)
        #
        # Takes ML-KEM-768 from the net-ssh-ext gem when it is installed, otherwise
        # needs OpenSSL 3.5 or later and an openssl gem with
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

          # Gives a net-ssh-ext ML-KEM-768 key pair the OpenSSL::PKey methods this class uses
          NetSSHExtKey = Struct.new(:key_pair) do
            def self.generate
              new(Net::SSH::Ext::MLKEM768::KeyPair.generate)
            end

            def raw_public_key
              key_pair.public_key
            end

            def decapsulate(ciphertext)
              key_pair.decapsulate(ciphertext)
            end
          end

          def self.x25519_supported?
            Curve25519Sha256Loader::LOADED
          end

          def self.net_ssh_ext_supported?
            x25519_supported? && ExtLoader.provides?(:MLKEM768)
          end

          def self.openssl_supported?
            return false unless OpenSSL::PKey::PKey.method_defined?(:decapsulate)

            OpenSSL::PKey.generate_key(MLKEM)
            true
          rescue OpenSSL::PKey::PKeyError
            false
          end

          def self.generate_openssl_mlkem_key
            OpenSSL::PKey.generate_key(MLKEM)
          end

          class << self
            # Makes each ML-KEM-768 key; prefers net-ssh-ext, since installing it is how a user asks for it
            attr_accessor :mlkem_key_generator
          end

          self.mlkem_key_generator =
            if net_ssh_ext_supported?
              NetSSHExtKey.method(:generate)
            elsif openssl_supported?
              method(:generate_openssl_mlkem_key)
            end

          SUPPORTED = !mlkem_key_generator.nil?

          def digester
            OpenSSL::Digest::SHA256
          end

          private

          def generate_key
            Keys.new(self.class.mlkem_key_generator.call, OpenSSL::PKey.generate_key(X25519))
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

            ciphertext = server_reply.byteslice(0, MLKEM_CIPHERTEXT_BYTES)
            server_x25519 = OpenSSL::PKey.new_raw_public_key(X25519, server_reply.byteslice(MLKEM_CIPHERTEXT_BYTES, X25519_KEY_BYTES))

            SharedSecret.new(digester.digest(ecdh.mlkem.decapsulate(ciphertext) + ecdh.x25519.derive(server_x25519)))
          end
        end
      end
    end
  end
end
