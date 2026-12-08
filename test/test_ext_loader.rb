require_relative 'common'
require 'net/ssh/ext_loader'

class TestExtLoader < NetSSHTest
  def test_provides_available_feature
    skip "net-ssh-ext is not installed: #{Net::SSH::ExtLoader::ERROR.message}" unless Net::SSH::ExtLoader::LOADED
    assert Net::SSH::ExtLoader.provides?(:MLKEM768)
  end

  def test_does_not_provide_unknown_feature
    refute Net::SSH::ExtLoader.provides?(:NoSuchFeature)
  end
end
