require 'openssl'
require 'net/ssh/buffer'
require 'net/ssh/transport/kex/abstract5656'
require 'net/ssh/transport/kex/curve25519_sha256_loader'

module Net
  module SSH
    module Transport
      module Kex
        # Hybrid ML-KEM-768 + X25519 key exchange (draft-ietf-sshm-mlkem-hybrid-kex), OpenSSH's default since 10.0.
        #
        # X25519 comes from the openssl gem. ML-KEM-768 comes from the first available of BACKENDS:
        # the net-ssh-ext gem, or the openssl gem once it supports KEMs.
        class MLKEM768X25519Sha256 < Abstract5656
          MLKEM_PUBLIC_KEY_BYTES = 1184
          MLKEM_CIPHERTEXT_BYTES = 1088
          MLKEM_SHARED_SECRET_BYTES = 32
          X25519_KEY_BYTES = 32

          class UnsupportedError < StandardError; end

          # The hybrid shared secret K is an SSH string, not an mpint.
          class StringEncodedSharedSecret
            def initialize(bytes)
              @bytes = bytes
            end

            def to_ssh
              @bytes
            end

            def ==(other)
              other.respond_to?(:to_ssh) && to_ssh == other.to_ssh
            end
          end

          # Uses the optional net-ssh-ext gem.
          module NetSSHExtBackend
            def self.load!
              require 'net/ssh/ext'
            end

            def self.generate_key
              Net::SSH::Ext::MLKEM768::KeyPair.generate
            end

            def self.encapsulate(public_key)
              Net::SSH::Ext::MLKEM768.encapsulate(public_key)
            end
          end

          # Uses the KEM API proposed in ruby/openssl#1062.
          module OpenSSLBackend
            ALGORITHM = 'ML-KEM-768'.freeze

            KeyPair = Struct.new(:pkey) do
              def public_key
                pkey.raw_public_key
              end

              def decapsulate(ciphertext)
                pkey.decapsulate(ciphertext)
              end
            end

            def self.load!
              return if OpenSSL::PKey::PKey.method_defined?(:encapsulate) && OpenSSL::PKey::PKey.method_defined?(:decapsulate)

              raise UnsupportedError, "openssl gem #{OpenSSL::VERSION} has no KEM support"
            end

            def self.generate_key
              KeyPair.new(OpenSSL::PKey.generate_key(ALGORITHM))
            end

            def self.encapsulate(public_key)
              OpenSSL::PKey.new_raw_public_key(ALGORITHM, public_key).encapsulate
            end
          end

          BACKENDS = [NetSSHExtBackend, OpenSSLBackend].freeze

          class << self
            attr_accessor :backend
          end

          def self.ensure_supported!
            raise UnsupportedError, Curve25519Sha256Loader::ERROR&.message || 'X25519 is unavailable' unless Curve25519Sha256Loader::LOADED

            errors = []
            self.backend = BACKENDS.find do |candidate|
              candidate.load!
              self_test(candidate)
              true
            rescue LoadError, StandardError => e
              errors << "#{candidate.to_s.split('::').last}: #{e.message}"
              false
            end
            raise UnsupportedError, "no ML-KEM-768 backend (#{errors.join('; ')})" unless backend
          end

          def self.self_test(backend)
            key = backend.generate_key
            ciphertext, secret = backend.encapsulate(key.public_key)
            unless key.public_key.bytesize == MLKEM_PUBLIC_KEY_BYTES && ciphertext.bytesize == MLKEM_CIPHERTEXT_BYTES &&
                   secret.bytesize == MLKEM_SHARED_SECRET_BYTES && key.decapsulate(ciphertext) == secret
              raise UnsupportedError, 'ML-KEM-768 self test failed'
            end
          end

          def digester
            OpenSSL::Digest::SHA256
          end

          private

          def generate_key
            { mlkem: self.class.backend.generate_key, x25519: Curve25519Sha256.generate_x25519_key }
          end

          def ecdh_public_key_bytes
            @ecdh_public_key_bytes ||= ecdh[:mlkem].public_key + ecdh[:x25519].raw_public_key
          end

          def compute_shared_secret(server_reply)
            unless server_reply.bytesize == MLKEM_CIPHERTEXT_BYTES + X25519_KEY_BYTES
              raise Net::SSH::Exception, 'invalid mlkem768x25519-sha256 server reply'
            end

            ciphertext = server_reply.byteslice(0, MLKEM_CIPHERTEXT_BYTES)
            server_x25519 = Curve25519Sha256.new_raw_public_key(server_reply.byteslice(MLKEM_CIPHERTEXT_BYTES, X25519_KEY_BYTES))

            mlkem_secret = ecdh[:mlkem].decapsulate(ciphertext)
            x25519_secret = ecdh[:x25519].derive(server_x25519)
            StringEncodedSharedSecret.new(Net::SSH::Buffer.from(:string, digester.digest(mlkem_secret + x25519_secret)).to_s)
          end
        end
      end
    end
  end
end
