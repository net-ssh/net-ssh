require_relative '../common'
require 'net/ssh/authentication/mldsa44_ed25519'
require 'net/ssh/key_factory'

module Authentication
  # Test vectors are from OpenSSH's regress/unittests/sshkey and
  # regress/unittests/sshsig test data.
  class TestMLDSA44Ed25519 < NetSSHTest
    def setup
      skip "ML-DSA-44/Ed25519 is not available" unless Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED
    end

    def test_load_private_key
      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_no_pwd)
      pub_key = Net::SSH::KeyFactory.load_data_public_key(public_key)

      assert_instance_of Net::SSH::Authentication::MLDSA44Ed25519::PrivKey, priv_key
      assert_instance_of Net::SSH::Authentication::MLDSA44Ed25519::PubKey, pub_key
      assert_equal 'ssh-mldsa44-ed25519', priv_key.ssh_type
      assert_equal pub_key.to_blob, priv_key.to_blob
      assert_equal key_fingerprint_sha256, pub_key.fingerprint('sha256')
      assert_equal key_fingerprint_sha256, priv_key.public_key.fingerprint('sha256')
    end

    def test_load_encrypted_private_key
      skip "bcrypt_pbkdf is not available on JRuby" if defined?(JRUBY_VERSION)

      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_pwd, 'mekmitasdigoat', false)
      assert_equal Net::SSH::KeyFactory.load_data_public_key(public_key).to_blob, priv_key.to_blob
    end

    def test_sign_and_verify
      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_no_pwd)
      pub_key = Net::SSH::KeyFactory.load_data_public_key(public_key)

      signature = priv_key.ssh_do_sign("Hello")
      assert_equal 2484, signature.bytesize
      assert pub_key.ssh_do_verify(signature, "Hello")
      refute pub_key.ssh_do_verify(signature, "Hello!")
    end

    def test_verify_requires_both_signatures
      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_no_pwd)
      pub_key = priv_key.public_key
      signature = priv_key.ssh_do_sign("Hello")

      bad_mldsa = signature.dup
      bad_mldsa.setbyte(0, bad_mldsa.getbyte(0) ^ 1)
      refute pub_key.ssh_do_verify(bad_mldsa, "Hello")

      bad_ed25519 = signature.dup
      bad_ed25519.setbyte(-1, bad_ed25519.getbyte(-1) ^ 1)
      refute pub_key.ssh_do_verify(bad_ed25519, "Hello")

      refute pub_key.ssh_do_verify(signature[0...-1], "Hello")
    end

    def test_verify_openssh_signature
      # SSHSIG blob, see OpenSSH's PROTOCOL.sshsig
      blob = Net::SSH::Buffer.new(sshsig.lines[1...-1].join.unpack1('m'))
      assert_equal 'SSHSIG', blob.read(6)
      assert_equal 1, blob.read_long
      pub_key = Net::SSH::Buffer.new(blob.read_string).read_key
      namespace = blob.read_string
      _reserved = blob.read_string
      hash_algorithm = blob.read_string
      signature = Net::SSH::Buffer.new(blob.read_string)
      assert_equal 'ssh-mldsa44-ed25519', signature.read_string
      signature = signature.read_string

      signed_data = Net::SSH::Buffer.from(:raw, 'SSHSIG', :string, namespace, :string, '', :string, hash_algorithm,
                                          :string, OpenSSL::Digest.digest(hash_algorithm, sshsig_message)).to_s

      assert_instance_of Net::SSH::Authentication::MLDSA44Ed25519::PubKey, pub_key
      assert_equal Net::SSH::KeyFactory.load_data_public_key(sshsig_public_key).to_blob, pub_key.to_blob
      assert pub_key.ssh_do_verify(signature, signed_data)
      refute pub_key.ssh_do_verify(signature, "#{signed_data}x")
    end

    def test_private_key_not_matching_public_key_should_raise
      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_no_pwd)
      other_public_key = Net::SSH::Authentication::MLDSA44Ed25519::PrivKey.new("\x01" * 64).public_key_bytes
      buffer = Net::SSH::Buffer.from(:string, other_public_key, :string, priv_key.private_key_bytes)

      assert_raises(ArgumentError) { buffer.read_private_keyblob('ssh-mldsa44-ed25519') }
    end

    def test_inspect_should_not_include_private_key
      priv_key = Net::SSH::KeyFactory.load_data_private_key(private_key_no_pwd)
      refute_includes priv_key.inspect, 'private_key_bytes'
      assert_includes priv_key.inspect, key_fingerprint_sha256
      assert_includes priv_key.public_key.inspect, key_fingerprint_sha256
    end

    def test_invalid_public_key_length_should_raise
      buffer = Net::SSH::Buffer.from(:string, 'ssh-mldsa44-ed25519', :string, "\x00" * 32)
      assert_raises(ArgumentError) { buffer.read_key }
    end

    private

    def sshsig_message
      'This is a test, this is only a test'
    end

    def key_fingerprint_sha256
      'SHA256:PwdCORll4fc1VZuqA0RN3k0MLS16G7vc0KffRBzIiHw'
    end

    def public_key
      'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA5vnf402KSS7+u01Wy0CDdPz5VPz6f5ZiaMjw//F+fA/4KTsZuNZHhYpCEsN4LHoiOfqMKVurC9OwvGSttaW8rTYQXXeibA2/r+b4aI61FRpX8fBq69l/nAfG6AHYpgTEczrEuOsfvTqqxvOCmTjcLQlUzGAmmEAKxC5hkoqThlYpPDy1mBpWKZaQhU0faGfRiuHnWDiCDnFTmRFyRmj+z60pAY6/8ruggW294qFdNrpMtYYsiWXl6mObMdvqci0USq9d6JEoI7UxGZt+a5neh0v8KPVdzd3c8rMp7ZB5MorS7QQiOS7qykYl/mFSkPmvLJBTvg7JywrdQls0EErRX1o9Unm3ocIOJ111qOaWTO3WE8S0otCpL+WVVP5m/fNzFffGlD1cRdOKMQqu69pqLcSfp3u1p//yEt7bmtu6FEpohwCHXal16uCGa6l+lLuhpgrPREGVnsuR6/btT4+3AFKP4JlxEXBofkmxIcG/3oQGyI2yY6QJTkTFCbfmaFNH7/Z8qqrmz3npdEWwSCTK8ZiZKosqGt5DmHLg73ntSS8gmoqbSCcTajwdTATn08xedyKS5yQEU2t8is4PM7xXMZeXWhmzBHouPsXY5Pe4VG+x9X9ScpczdTEZOHDBxiJsUk+MN/8hCg/VHUF7v1Z3BmTpvBJQl4Hl7rk/6N3AtYL9MQQ7q0tjXabpIYhQpe2USKZcqTkEbvSgegQmJSBXZqdHJCdJehRp6ZEGPIO0uDJJef1cUbNrB6oVcIz7Ev0VmGIUjZslXpCJylZ3QQNIZltAmprqlGJAogsVWErSCVaFKVAjWSZM3BtbNcwx/RdVOhsNr1Hx6niLQ8ZLk5dVqF8ZNeRCCh5xEkcoWGCQgD00BpJo9eP2GRTWS1ur7gcc5wmBlf2CATc+Tqms8+CkSNqQMqZ4rFYbFlK5C9cbTEJ/l+GfcaXFQ6u8KFO0pJW/XC7U4eRVJxb7EA823Bnk8SmvcWQakfguY5rZL2o9LbfCKV6tNFLMsSwWKtlg64k+zeVsbnaapR7jmP/mGYJxI0qXlhW1C0XLZwhvM3766bkjfdEqLdyu27IeyMNgXaf/0xp9UZXQwGg9Xz+c8a+EDKt5HpL8IvRlEPFkw1zipicglT3mcsmoXWLa8UZh7DQbgqCtlsrDwz9XLkqhlwsj6pF00vS8kTDqtdcd9g/3kt8d9chdGpWiA/mTx+gYS9LFG5wKW7PVYZyj1L0HN2X+Rce7O+FrJshMs4GGmezRb6G9ZY9nusdH1GMn/9S7a33U1LiBp4XMM/vhj1aYWor3BBCstaJnED6A5aSDBg5nixTeAhvyKkYlgQgRMhvwthssmjSGt1lnOszuQjeBLSKdlcXPmr0apHGtSCYai8PL7zdEnk4DK6Ul6jL+hAWs5F0J2R32j1OCCUlbS3xziOpWKGxXPrEJ0+g0aF15cKfvPzJ8zchPPC5QcjFmSgXfh/3xNzN0ktGAfoU1ko5asfAJwqd8dN6KWoLh68VDnztQg2nGQtXlrRZK/emNaeIRJbF+6pVjzCwFnFJbgXPqG1Yr0KwqOP0/guYO11QTszlNJi8WidtPa3NhB6JcXvpZUpWBYk1khEnX3KRGW5GVflOgWq4PYHG7GFUp26iaKuoUg17qx7NMSJzq/UoLOYIu3oKMzuLZqc2f8PEy7ZXaeRrg07R1EfSL4dfpZ2eKy4ldxHPfqhYKExEC8UfMLgR1YBzYpyB5OyRDMoRgxOu322bmeX6gYN3u5IrC1DIIuFSbih8v0+4KSYIfJ+TRjI18cCBC MLDSA44-ED25519 test key #1'
    end

    def private_key_no_pwd
      <<~KEY
        -----BEGIN OPENSSH PRIVATE KEY-----
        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
        N0IGtleSAjMQEC
        -----END OPENSSH PRIVATE KEY-----
      KEY
    end

    def private_key_pwd
      <<~KEY
        -----BEGIN OPENSSH PRIVATE KEY-----
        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
        -----END OPENSSH PRIVATE KEY-----
      KEY
    end

    # regress/unittests/sshsig/testdata/mldsa44-ed25519.pub
    def sshsig_public_key
      'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVADV//cttV0qMAA4ZoVrwmYolFA6HI8JjhSUxuUX4AULZ9+PDBx4ZOyJ9saPOxtUjDYu1c4rUuI01BideFv/i2LKNz8eG2m6CZPrsEQUIfOgSk9JGfDdbGEeWo5OGc9zyRed1D2E57ImMGAB6e+4uK8KjruZz28SVNnBqVyGqi1k3bn86McvdYzd1H6MqRCO2jiDbqN83rwXQvstRtBDlRgr46laiSbtUKcU6CFvO8p/oK1AikgmY6UkdXWk+wYr0q3kSTVffLU4f+w8jZ/W7AkQZlShPEjFeMfRRBOZ1WYg/ccAlpZPLdCeNYPxJ1CMQMZgpFiAVOpHnMFPSqd49mBDS7qUBLJTOMWyLU4BMOdYJ78EZi/3/gJAoI33JG77bwn/muFMx4ePmRHNwdSSdL3jfNFGKw3e3jTS0//3fx53KOOrctEzNzuOS0hoqQrealNqDjjHbh+ZOJmr/MzhoPgDUwAbO1Fbagw0KTIvX8pf8V91ZdchIBBYqeosXt60znecw8kspZdl4z7R9tXKSEArqkSdQ/hTXqgHpK42fgvBg8SlUMbvFuJ4tIH4B/ZIRzOM0ZMy9FVkB2cwMThZmplGFQNGpkXw63Zs05N+Dek9XVqWx+mP7pJpxJs500uHGsC+mpkvGuUMhwNNTuGj77/vrLsnnITrO39eHqur/j98yvLdk810By/bFBoxUzajOFXBSP4vFB4jrZZHRNstivDVBO9xbeVtEsLDI+xvQoFzxec6kQrbg/42ZlP4Vjc/Cs9cdKjcI+BcPOEHk7j1FWj+jU9L1KncuvwkiqKWfJE3KOEHaOMNq02FcpDbkytcnbdhuw3/WFjk6F0WXNsAU5Z5D2zRxBZ8jRkKYMujtcGijuwVwapaQwsJJ/etasE8fWTf+0ylWGkgZQGkXwKVTrZkbEVE+Z5kNwqHimtLk5/2VBmReSdkZMKlQJ72qgzmiSwPKHZ1S2crbBVQCO2GeLM7vcRauoY0oGHu16ECHf94YaYf48Kvm9Oi3dkg1FsWVyaaTJTQJHlrsIuuI5nNWhLbbpVW52iwgpLpoyMZZ/blzbXkyYRavrhcw6IQVApRQvxBGQZ0JoI9gIlHEyPKPp2utC9K+nkddgT2lL4Zjg+p9BVAPFnxraWnEJuP+yS6yorxCOUmU8zNkz5ag9/V2xgcvYMJe+w3pqiw4Z9wmmbCl2vUfYCQaEbJrHThmOdwFv+SQj0AG99u6Jjq7aUkS1hTh1dXykZF2cGwJcTyVcEUrqbZTxnJKeNdUEm7RNUAp0RGiwUakNmqdg+Z3G9VL7oD5+lqxKaTrdJ6Py20Z+EvM9xt63+IjvwcIu0PakdAHm3Iqs0QJTHy6i2eSdPlQ4g4hyp1K/vOtUCg95MK+QZ2KkTMYJ3l9EDokIWxhuwFj9gHj49ix6ucp8kUVxUtFgWB4voVHZ7XnxBnltGkxRAvwSMFXNt/rk45iBzXOsRtOgCVw+oxhtc7l1xhn/9vsE5RYUnVXDxFDb8msk1gqZ6mOOApeT7Awe+aiIvGUfsVmvdzxz5VDhyT4WWNkTxLb5n+IXlpodj1InBhopzJ+uLGljdbTYDu3451mUMpuWpx2oV7vzzhMTpx6NaXRJw6/Ya9NrpSKOvTw3E91JS1K5E2OlCd6hSuwxk1DtAVIODUyRaBXUGq3nSwO3C1HUUoVRE21pW+NDNgahA5dGHisY0sVaRRKg093pTocPhf5Pna7tvKe53RNr0SfegfebNDmo85zIPkV+lil/e6rWRN3sNWGP92mOz6OR70R2keBOjFs/'
    end

    def sshsig
      <<~SIGNATURE
        -----BEGIN SSH SIGNATURE-----
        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
        -----END SSH SIGNATURE-----
      SIGNATURE
    end
  end

  # Fails rather than skips when the OpenSSL backend supports ML-DSA-44 and
  # Ed25519, so that a broken implementation can't make every test above skip.
  # Probes the backend instead of checking versions, as system crypto policies,
  # FIPS mode or other libraries (LibreSSL, AWS-LC) may differ.
  class TestMLDSA44Ed25519Supported < NetSSHTest
    def test_supported_when_openssl_supports_mldsa
      skip "OpenSSL backend lacks ML-DSA-44 or Ed25519" unless backend_supports_mldsa44_ed25519?

      assert Net::SSH::Authentication::MLDSA44Ed25519::SUPPORTED
    end

    private

    def backend_supports_mldsa44_ed25519?
      mldsa = OpenSSL::PKey.generate_key("ML-DSA-44")
      ed25519 = OpenSSL::PKey.generate_key("ED25519")
      mldsa.verify(nil, mldsa.sign(nil, "probe"), "probe") && ed25519.verify(nil, ed25519.sign(nil, "probe"), "probe")
    rescue OpenSSL::PKey::PKeyError, NoMethodError, NotImplementedError
      false
    end
  end
end
