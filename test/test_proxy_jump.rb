require_relative 'common'
require 'tmpdir'
require 'net/ssh/proxy/jump'

class TestProxyJump < NetSSHTest
  def test_is_a_proxy_command
    proxy = Net::SSH::Proxy::Jump.new("user@jumphost")
    assert proxy.is_a?(Net::SSH::Proxy::Command)
  end

  def test_host
    proxy = Net::SSH::Proxy::Jump.new("jumphost")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -W %h:%p jumphost", proxy.command_line_template
  end

  def test_user_host
    proxy = Net::SSH::Proxy::Jump.new("sally@proxy")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -l sally -W %h:%p proxy", proxy.command_line_template
  end

  def test_user_host_port
    proxy = Net::SSH::Proxy::Jump.new("bob@jump:2222")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -l bob -p 2222 -W %h:%p jump", proxy.command_line_template
  end

  def test_multiple_jump_proxies
    proxy = Net::SSH::Proxy::Jump.new("user1@proxy1,user2@proxy2,user3@proxy3")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -l user1 -J user2@proxy2,user3@proxy3 -W %h:%p proxy1", proxy.command_line_template
  end

  def test_shell_metacharacters_are_rejected
    ["u$(id)@jump", "user@jump;id", "jump,u$(id)@proxy2", "proxy1,user2@proxy2;id"].each do |jump|
      assert_raises(ArgumentError) { Net::SSH::Proxy::Jump.new(jump).build_proxy_command_equivalent }
    end
  end

  def test_config_path_is_escaped
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: "/home/user/my config")
    assert_equal "ssh -F /home/user/my\\ config -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_path_percent_is_escaped
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: "/home/user/%h config")
    assert_equal "ssh -F /home/user/\\%%h\\ config -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_override
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: "/home/user/.ssh/config2")
    assert_equal "ssh -F /home/user/.ssh/config2 -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_false
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: false)
    assert_equal "ssh -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_true
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: true)
    assert_equal "ssh -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_true_with_extra_default_files_passes_them_all
    Net::SSH::Config.stubs(:default_files).returns(%w[~/.ssh/config /etc/ssh_config /etc/ssh/ssh_config /project/.ssh/config])
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: true)
    config_file = assert_generated_config(proxy)
    assert_equal ["Include \"#{File.expand_path('~/.ssh/config')}\"\n",
                  "Include \"/etc/ssh_config\"\n",
                  "Include \"/etc/ssh/ssh_config\"\n",
                  "Include \"/project/.ssh/config\"\n"], File.readlines(config_file)
  end

  def test_config_omitted_with_extra_default_files_passes_them_all
    Net::SSH::Config.stubs(:default_files).returns(%w[~/.ssh/config /etc/ssh_config /etc/ssh/ssh_config /project/.ssh/config])
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(user: "deploy")
    assert_equal 4, File.readlines(assert_generated_config(proxy)).size
  end

  def test_config_nil
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: nil)
    assert_equal "ssh -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_array_passes_every_file
    proxy = Net::SSH::Proxy::Jump.new("a@proxy:2222,b@proxy2")
    proxy.build_proxy_command_equivalent(config: ["/home/user/config", "/home/my \"quoted\" dir\\config"])
    config_file = assert_generated_config(proxy, prefix: "ssh -l a -p 2222 -J b@proxy2 ")
    assert_equal ["Include \"/home/user/config\"\n",
                  "Include \"/home/my \\\"quoted\\\" dir\\\\config\"\n"], File.readlines(config_file)
  end

  def test_config_array_with_one_file
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: ["/home/user/my config"])
    assert_equal "ssh -F /home/user/my\\ config -W %h:%p proxy", proxy.command_line_template
  end

  def test_config_array_with_newline_in_path_is_rejected
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    assert_raises(ArgumentError) { proxy.build_proxy_command_equivalent(config: ["/a", "/b\nProxyCommand id"]) }
  end

  def test_generated_config_is_reused_while_the_files_do_not_change
    proxy = Net::SSH::Proxy::Jump.new("proxy")
    proxy.build_proxy_command_equivalent(config: ["/a", "/b"])
    first = proxy.command_line_template
    proxy.build_proxy_command_equivalent(config: ["/a", "/b"])
    assert_equal first, proxy.command_line_template
    proxy.build_proxy_command_equivalent(config: ["/a", "/c"])
    refute_equal first, proxy.command_line_template
  end

  def test_options
    proxy = Net::SSH::Proxy::Jump.new("proxy", options: { "StrictHostKeyChecking" => "no", "UserKnownHostsFile" => "/dev/null", ConnectTimeout: 5 })
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -W %h:%p proxy", proxy.command_line_template
  end

  def test_options_repeated_with_an_array
    proxy = Net::SSH::Proxy::Jump.new("proxy", options: { "IdentityFile" => ["/home/user/jump", "/home/user/jump old"], "StrictHostKeyChecking" => "no" })
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -o IdentityFile=/home/user/jump -o IdentityFile=/home/user/jump\\ old -o StrictHostKeyChecking=no -W %h:%p proxy", proxy.command_line_template
  end

  def test_options_empty_array_passes_nothing
    proxy = Net::SSH::Proxy::Jump.new("proxy", options: { "IdentityFile" => [], "StrictHostKeyChecking" => "no" })
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -o StrictHostKeyChecking=no -W %h:%p proxy", proxy.command_line_template
  end

  def test_options_nil_value_raises
    error = assert_raises(ArgumentError) { Net::SSH::Proxy::Jump.new("proxy", options: { "IdentityFile" => nil }) }
    assert_equal 'nil is not allowed for "IdentityFile" in Net::SSH::Proxy::Jump options; omit the option to use the default or ssh_config value', error.message
  end

  def test_options_array_containing_nil_raises
    error = assert_raises(ArgumentError) { Net::SSH::Proxy::Jump.new("proxy", options: { "IdentityFile" => ["/home/user/jump", nil], "SendEnv" => [nil] }) }
    assert_equal 'nil is not allowed for "IdentityFile", "SendEnv" in Net::SSH::Proxy::Jump options; omit the option to use the default or ssh_config value', error.message
  end

  def test_options_are_escaped
    proxy = Net::SSH::Proxy::Jump.new("proxy", options: { "IdentityFile" => "/home/user/my key", "ProxyCommand" => "nc %h %p; id" })
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -o IdentityFile=/home/user/my\\ key -o ProxyCommand=nc\\ \\%%h\\ \\%%p\\;\\ id -W %h:%p proxy", proxy.command_line_template
  end

  def test_multiple_jump_proxies_with_ports
    proxy = Net::SSH::Proxy::Jump.new("a@h1:2222,b@h2:2200,h3")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -l a -p 2222 -J b@h2:2200,h3 -W %h:%p h1", proxy.command_line_template
  end

  def test_ipv6_jump_proxies
    proxy = Net::SSH::Proxy::Jump.new("a@[::1]:2222,b@[fe80::1]:2200,[::2]")
    proxy.build_proxy_command_equivalent
    assert_equal "ssh -l a -p 2222 -J b@\\[fe80::1\\]:2200,\\[::2\\] -W %h:%p \\[::1\\]", proxy.command_line_template
  end

  def test_extra_jump_with_shell_payload_in_path_is_rejected_and_never_runs
    Dir.mktmpdir do |dir|
      marker = File.join(dir, "marker")
      proxy = Net::SSH::Proxy::Jump.new("deploy@bastion.internal,evil/x&$(touch$IFS#{marker})")
      error = assert_raises(StandardError) { proxy.open("target", 22) }
      refute File.exist?(marker), "payload in the -J hop was executed"
      assert_kind_of ArgumentError, error
    end
  end

  def test_jump_with_more_than_user_host_port_is_rejected
    ["jump/path", "jump/", "jump?x", "jump#x", "user:secret@jump", "user@", "",
     "proxy1,jump/path", "proxy1,jump?x", "proxy1,jump#x", "proxy1,user:secret@jump", "proxy1,", "proxy1,,proxy3"].each do |jump|
      assert_raises(ArgumentError, jump.inspect) { Net::SSH::Proxy::Jump.new(jump).build_proxy_command_equivalent }
    end
  end

  private

  def assert_generated_config(proxy, prefix: "ssh ")
    match = /\A#{Regexp.escape(prefix)}-F (\S+) -W %h:%p \S+\z/.match(proxy.command_line_template)
    assert match, proxy.command_line_template
    config_file = Shellwords.split(match[1].gsub("%%", "%")).first
    assert File.file?(config_file), config_file
    config_file
  end
end
