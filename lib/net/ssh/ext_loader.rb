module Net
  module SSH
    # Loads the optional net-ssh-ext gem, which provides native implementations.
    module ExtLoader
      begin
        require 'net/ssh/ext'
        LOADED = true
        ERROR = nil
      rescue LoadError => e
        LOADED = false
        ERROR = e
      end

      # Whether the installed net-ssh-ext has the given feature, such as :MLKEM768
      def self.provides?(feature)
        LOADED && Net::SSH::Ext.const_defined?(feature, false)
      end
    end
  end
end
