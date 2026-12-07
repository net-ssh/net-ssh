require 'openssl'
require 'net/ssh/authentication/ed25519_loader'
require 'net/ssh/authentication/pub_key_fingerprint'

module Net
  module SSH
    module Authentication
      # Hybrid ML-DSA-44 and Ed25519 composite signatures used by OpenSSH since 10.6
      # (defined in https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/), following the
      # COMPSIG-MLDSA44-Ed25519-SHA512 scheme of draft-ietf-lamps-pq-composite-sigs.
      # A signature is valid only if both component signatures verify.
      module MLDSA44Ed25519
        SSH_TYPE = "ssh-mldsa44-ed25519"

        MLDSA_OID = "2.16.840.1.101.3.4.3.17"
        MLDSA_PUBLIC_KEY_BYTES = 1312
        MLDSA_SEED_BYTES = 32
        MLDSA_SIGNATURE_BYTES = 2420
        ED25519_KEY_BYTES = ED25519::KEY_BYTES
        ED25519_SIGNATURE_BYTES = 64

        # mldsaPK || ed25519PK
        PUBLIC_KEY_BYTES = MLDSA_PUBLIC_KEY_BYTES + ED25519_KEY_BYTES
        # mldsaSeed || ed25519Seed
        PRIVATE_KEY_BYTES = MLDSA_SEED_BYTES + ED25519_KEY_BYTES
        # mldsaSig || ed25519Sig
        SIGNATURE_BYTES = MLDSA_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES

        COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".b.freeze
        COMPOSITE_LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512".b.freeze
        # The ML-DSA component is signed with the composite label as its context string.
        MLDSA_SIGN_OPTIONS = { "context-string" => COMPOSITE_LABEL }.freeze

        # M' = Prefix || Label || len(ctx) || ctx || SHA512(M), with an empty ctx.
        def self.message_representative(data) # :nodoc:
          COMPOSITE_PREFIX.b << COMPOSITE_LABEL << "\x00" << OpenSSL::Digest.digest("SHA512", data)
        end

        # ML-DSA keys are imported from DER rather than with OpenSSL::PKey.new_raw_*_key,
        # which only accepts ML-DSA algorithm names from openssl 4.0.0 on.
        def self.new_mldsa_public_key(key) # :nodoc:
          validate_key_bytes!(key, "ML-DSA-44 public key", MLDSA_PUBLIC_KEY_BYTES)
          der = OpenSSL::ASN1::Sequence(
            [
              OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(MLDSA_OID)]),
              OpenSSL::ASN1::BitString(key.b)
            ]
          ).to_der
          OpenSSL::PKey.read(der)
        end

        def self.new_mldsa_private_key(seed) # :nodoc:
          validate_key_bytes!(seed, "ML-DSA-44 seed", MLDSA_SEED_BYTES)
          # PKCS#8 seed-only private key form (RFC 9881): [0] IMPLICIT OCTET STRING
          private_key = OpenSSL::ASN1::ASN1Data.new(seed.b, 0, :CONTEXT_SPECIFIC)
          der = OpenSSL::ASN1::Sequence(
            [
              OpenSSL::ASN1::Integer(0),
              OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(MLDSA_OID)]),
              OpenSSL::ASN1::OctetString(private_key.to_der)
            ]
          ).to_der
          OpenSSL::PKey.read(der)
        end

        def self.validate_key_bytes!(key, label, expected_bytes) # :nodoc:
          raise ArgumentError, "invalid #{SSH_TYPE} #{label}" unless key.respond_to?(:bytesize) && key.bytesize == expected_bytes
        end

        # An ssh-mldsa44-ed25519 public key.
        class PubKey
          include Net::SSH::Authentication::PubKeyFingerprint

          def initialize(data)
            MLDSA44Ed25519.validate_key_bytes!(data, "public key", PUBLIC_KEY_BYTES)
            @public_key_bytes = data.b
            @mldsa_key = MLDSA44Ed25519.new_mldsa_public_key(@public_key_bytes.byteslice(0, MLDSA_PUBLIC_KEY_BYTES))
            @ed25519_key = ED25519.new_public_key(@public_key_bytes.byteslice(MLDSA_PUBLIC_KEY_BYTES, ED25519_KEY_BYTES))
          end

          def self.read_keyblob(buffer)
            PubKey.new(buffer.read_string)
          end

          def to_blob
            Net::SSH::Buffer.from(:string, ssh_type, :string, @public_key_bytes).to_s
          end

          def ssh_type
            SSH_TYPE
          end

          def ssh_signature_type
            ssh_type
          end

          def ssh_do_verify(sig, data, options = {})
            return false unless sig.respond_to?(:bytesize) && sig.bytesize == SIGNATURE_BYTES

            message = MLDSA44Ed25519.message_representative(data)
            mldsa_sig = sig.byteslice(0, MLDSA_SIGNATURE_BYTES)
            ed25519_sig = sig.byteslice(MLDSA_SIGNATURE_BYTES, ED25519_SIGNATURE_BYTES)
            @mldsa_key.verify(nil, mldsa_sig, message, MLDSA_SIGN_OPTIONS) &&
              ED25519.verify(@ed25519_key, ed25519_sig, message)
          rescue OpenSSL::PKey::PKeyError
            false
          end

          def to_pem
            # Not PEM; KeyManager only uses it to compare public keys.
            ssh_type + [@public_key_bytes].pack("m")
          end

          def public_key_bytes
            @public_key_bytes.dup
          end

          def inspect
            "#<#{self.class.name} #{fingerprint('sha256')}>"
          end
        end

        # An ssh-mldsa44-ed25519 private key.
        class PrivKey
          attr_reader :public_key

          # Builds a key from OpenSSH's 64 byte private key (mldsaSeed || ed25519Seed),
          # checking it against +public_key_bytes+ when given.
          def initialize(private_key_bytes, public_key_bytes = nil)
            MLDSA44Ed25519.validate_key_bytes!(private_key_bytes, "private key", PRIVATE_KEY_BYTES)
            @private_key_bytes = private_key_bytes.b
            @mldsa_key = MLDSA44Ed25519.new_mldsa_private_key(@private_key_bytes.byteslice(0, MLDSA_SEED_BYTES))
            @ed25519_key = ED25519.new_private_key(@private_key_bytes.byteslice(MLDSA_SEED_BYTES, ED25519_KEY_BYTES))

            derived_public_key_bytes = @mldsa_key.raw_public_key + @ed25519_key.raw_public_key
            if public_key_bytes && public_key_bytes.b != derived_public_key_bytes
              raise ArgumentError, "#{SSH_TYPE} public key does not match private key"
            end

            @public_key = PubKey.new(derived_public_key_bytes)
          end

          # Reads the private key fields of an OpenSSH private key or agent
          # message: string public key, string private key.
          def self.read_keyblob(buffer)
            public_key_bytes = buffer.read_string
            private_key_bytes = buffer.read_string
            PrivKey.new(private_key_bytes, public_key_bytes)
          end

          def to_blob
            public_key.to_blob
          end

          def ssh_type
            SSH_TYPE
          end

          def ssh_signature_type
            ssh_type
          end

          def ssh_do_sign(data, sig_alg = nil)
            message = MLDSA44Ed25519.message_representative(data)
            @mldsa_key.sign(nil, message, MLDSA_SIGN_OPTIONS) + ED25519.sign(@ed25519_key, message)
          end

          def public_key_bytes
            public_key.public_key_bytes
          end

          def private_key_bytes
            @private_key_bytes.dup
          end

          # Keeps the private key out of logs and exception messages.
          def inspect
            "#<#{self.class.name} #{public_key.fingerprint('sha256')}>"
          end
        end

        # Whether the OpenSSL backend can sign and verify with both halves. Needs
        # OpenSSL 3.5 or later for ML-DSA. NoMethodError covers openssl gems without
        # the raw key APIs; NoMethodError and NotImplementedError also cover partial
        # backends such as JRuby's openssl.
        def self.supported?
          key = PrivKey.new("\x00" * PRIVATE_KEY_BYTES)
          key.public_key.ssh_do_verify(key.ssh_do_sign(""), "")
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError, NoMethodError, NotImplementedError
          false
        end

        SUPPORTED = supported?
      end
    end
  end
end
