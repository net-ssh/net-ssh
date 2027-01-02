require_relative 'common'
require 'net/ssh'

class TestKeyExchange < NetSSHTest
  include IntegrationTestHelpers

  # The system sshd can be too old for ML-KEM and for sntrup761's name without @openssh.com,
  # which test_mlkem768x25519_sha256.rb and test_sntrup761x25519_sha512.rb test with a newer one
  (Net::SSH::Transport::Algorithms::DEFAULT_ALGORITHMS[:kex] - %w[mlkem768x25519-sha256 sntrup761x25519-sha512]).each do |kex|
    define_method("test_kex_#{kex}") do
      ret = Net::SSH.start("localhost", "net_ssh_1", password: 'foopwd', kex: kex) do |ssh|
        ssh.exec! "echo 'foo'"
      end
      assert_equal "foo\n", ret
      assert_equal 0, ret.exitstatus
    end
  end
end
