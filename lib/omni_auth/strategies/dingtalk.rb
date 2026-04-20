# frozen_string_literal: true

require 'omniauth-oauth2'

module OmniAuth
  module Strategies
    class Dingtalk < OmniAuth::Strategies::OAuth2
      option :name, 'dingtalk'

      option :client_options, {
        site: 'https://api.dingtalk.com',
        authorize_url: 'https://login.dingtalk.com/oauth2/auth',
        token_url: 'https://api.dingtalk.com/v1.0/oauth2/userAccessToken',
        userinfo_url: 'https://api.dingtalk.com/v1.0/contact/users/me'
      }

      option :authorize_params, {
        response_type: 'code',
        scope: 'openid corpid',
        prompt: 'consent'
      }

      uid { raw_info['unionId'] }

      info do
        {
          'nickname' => raw_info['nick'] || raw_info['name'],
          'name' => raw_info['nick'] || raw_info['name'],
          'email' => raw_info['email'].present? ? raw_info['email'] : "dingtalk_#{raw_info['unionId']}@placeholder",
          'mobile' => raw_info['mobile'],
          'image' => raw_info['avatarUrl']
        }
      end

      extra do
        { 'raw_info' => raw_info }
      end

      def raw_info
        @raw_info ||= client.request(:get, options.client_options[:userinfo_url], {
          headers: {
            'x-acs-dingtalk-access-token' => access_token.token,
            'Content-Type' => 'application/json; charset=utf-8'
          }
        }).parsed || {}
      end

      def build_access_token
        code = request.params['code']
        response = client.request(:post, options.client_options[:token_url], {
          body: {
            clientId: options.client_id,
            clientSecret: options.client_secret,
            code: code,
            grantType: 'authorization_code'
          }.to_json,
          headers: {
            'Content-Type' => 'application/json; charset=utf-8'
          }
        })

        data = response.parsed
        normalized = {
          'access_token' => data['accessToken'],
          'refresh_token' => data['refreshToken'],
          'expires_in' => data['expireIn']
        }

        ::OAuth2::AccessToken.from_hash(client, normalized)
      end

      def callback_url
        full_host + callback_path
      end
    end
  end
end