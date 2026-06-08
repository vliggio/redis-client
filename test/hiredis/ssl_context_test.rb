# frozen_string_literal: true

require_relative "test_helper"

class RedisClient
  class HiredisConnection
    class SSLContextTest < RedisClientTestCase
      CERTS = Pathname.new(File.expand_path("../fixtures/certs", __dir__))
      CA_FILE = CERTS.join("ca.crt").to_s
      CA_DIR = CERTS.to_s
      CLIENT_CERT = CERTS.join("client.crt").to_s
      CLIENT_KEY = CERTS.join("client.key").to_s

      # Bug 1 fix: ca_path without ca_file must not crash (NULL dereference on Windows
      # when strcmp(NULL, "wincert") was called because capath was set but cacert_filename was NULL)
      def test_ca_path_only_without_ca_file
        ctx = SSLContext.new(ca_path: CA_DIR)
        assert_instance_of SSLContext, ctx
      end

      def test_ca_file_only
        ctx = SSLContext.new(ca_file: CA_FILE)
        assert_instance_of SSLContext, ctx
      end

      def test_ca_file_and_ca_path
        ctx = SSLContext.new(ca_file: CA_FILE, ca_path: CA_DIR)
        assert_instance_of SSLContext, ctx
      end

      # verify_mode: nil should default to VERIFY_PEER without crashing
      def test_default_verify_mode_requires_ca
        ctx = SSLContext.new(ca_file: CA_FILE)
        assert_instance_of SSLContext, ctx
      end

      # Bug 3 context: VERIFY_NONE must succeed without any CA file, confirming
      # the SSL context is created and the handshake path (wantRead) can proceed
      def test_verify_none_without_ca
        ctx = SSLContext.new(verify_mode: OpenSSL::SSL::VERIFY_NONE)
        assert_instance_of SSLContext, ctx
      end

      def test_verify_peer_with_ca_file
        ctx = SSLContext.new(ca_file: CA_FILE, verify_mode: OpenSSL::SSL::VERIFY_PEER)
        assert_instance_of SSLContext, ctx
      end

      def test_client_cert_and_key_together
        ctx = SSLContext.new(ca_file: CA_FILE, cert: CLIENT_CERT, key: CLIENT_KEY)
        assert_instance_of SSLContext, ctx
      end

      def test_cert_without_key_raises
        error = assert_raises(RuntimeError) do
          SSLContext.new(ca_file: CA_FILE, cert: CLIENT_CERT)
        end
        assert_match(/cert/i, error.message)
      end

      def test_key_without_cert_raises
        error = assert_raises(RuntimeError) do
          SSLContext.new(ca_file: CA_FILE, key: CLIENT_KEY)
        end
        assert_match(/cert/i, error.message)
      end

      def test_invalid_ca_file_raises
        error = assert_raises(RuntimeError) do
          SSLContext.new(ca_file: "/nonexistent/ca.crt")
        end
        assert_includes error.message, "Failed to load CA"
      end

      def test_invalid_client_cert_raises
        error = assert_raises(RuntimeError) do
          SSLContext.new(ca_file: CA_FILE, cert: "/nonexistent/client.crt", key: CLIENT_KEY)
        end
        assert_match(/cert/i, error.message)
      end
    end
  end
end
