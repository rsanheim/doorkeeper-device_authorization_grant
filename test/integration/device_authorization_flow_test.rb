# frozen_string_literal: true

require 'test_helper'

module Doorkeeper
  module DeviceAuthorizationGrant
    class DeviceAuthorizationFlowTest < ActionDispatch::IntegrationTest
      setup do
        @application = Doorkeeper::Application.create!(
          name: 'Application',
          redirect_uri: 'https://example.com/application/redirect',
          confidential: false
        )
        @user = User.create!(name: 'Joe')
      end

      test 'POST /oauth/authorize_device returns a device authorization response' do
        assert_difference -> { DeviceGrant.count }, 1 do
          post '/oauth/authorize_device', params: { client_id: @application.uid }
        end

        assert_response :ok
        assert_equal 'application/json', response.media_type
        assert_equal 'no-store', response.headers['Cache-Control']

        device_grant = DeviceGrant.last
        assert_equal @application.id, device_grant.application_id
        assert_equal(
          {
            'device_code' => device_grant.device_code,
            'user_code' => device_grant.user_code,
            'verification_uri' => 'http://www.example.com/oauth/device',
            'verification_uri_complete' => "http://www.example.com/oauth/device?user_code=#{device_grant.user_code}",
            'expires_in' => 300,
            'interval' => 5
          },
          response.parsed_body.to_h
        )
      end

      test 'POST /oauth/authorize_device with an unknown client returns an invalid_client error' do
        assert_no_difference -> { DeviceGrant.count } do
          post '/oauth/authorize_device', params: { client_id: 'unknown' }
        end

        assert_response :unauthorized
        assert_equal 'invalid_client', response.parsed_body['error']
      end

      test 'POST /oauth/token returns authorization_pending until the user authorizes the device' do
        request_device_authorization

        request_access_token

        assert_response :bad_request
        assert_equal 'authorization_pending', response.parsed_body['error']
      end

      test 'POST /oauth/token returns slow_down when polling faster than the interval' do
        request_device_authorization
        request_access_token

        travel 4.seconds
        request_access_token

        assert_response :bad_request
        assert_equal 'slow_down', response.parsed_body['error']

        travel 6.seconds
        request_access_token

        assert_response :bad_request
        assert_equal 'authorization_pending', response.parsed_body['error']
      end

      test 'POST /oauth/token returns expired_token and deletes the device grant once the device code is expired' do
        request_device_authorization

        travel 301.seconds
        assert_difference -> { DeviceGrant.count }, -1 do
          request_access_token
        end

        assert_response :bad_request
        assert_equal 'expired_token', response.parsed_body['error']
      end

      test 'POST /oauth/token with an unknown device code returns an invalid_grant error' do
        request_device_authorization

        request_access_token(device_code: 'unknown')

        assert_response :bad_request
        assert_equal 'invalid_grant', response.parsed_body['error']
      end

      test 'GET /oauth/device redirects resource owners who are not authenticated' do
        get '/oauth/device'

        assert_redirected_to '/sign_in'
      end

      test 'GET /oauth/device renders the user code form' do
        sign_in

        get '/oauth/device'

        assert_response :ok
        assert_select 'h1', 'Authorize device'
        assert_select 'form[action="http://www.example.com/oauth/device"][method="post"]' do
          assert_select 'label[for="user_code"]', 'User code'
          assert_select 'input[name="user_code"]:not([value])'
          assert_select 'input[type="submit"][value="Authorize"]'
        end
      end

      test 'GET /oauth/device fills the form in with the user code of the complete verification URI' do
        sign_in

        get request_device_authorization['verification_uri_complete']

        assert_response :ok
        assert_select "input[name=\"user_code\"][value=\"#{@device_authorization['user_code']}\"]"
      end

      test 'GET /oauth/device responds to JSON requests with no content' do
        sign_in

        get '/oauth/device', as: :json

        assert_response :no_content
      end

      test 'POST /oauth/device with an invalid user code redirects back with a notice' do
        sign_in

        post '/oauth/device', params: { user_code: 'invalid' }

        assert_redirected_to '/oauth/device'
        follow_redirect!
        assert_select '.alert', 'The user code is invalid'
      end

      test 'POST /oauth/device with an invalid user code responds to JSON requests with an error' do
        sign_in

        post '/oauth/device', params: { user_code: 'invalid' }, as: :json

        assert_response :unprocessable_entity
        assert_equal({ 'errors' => ['The user code is invalid'] }, response.parsed_body.to_h)
      end

      test 'POST /oauth/device with an expired user code redirects back with a notice' do
        sign_in
        request_device_authorization

        travel 301.seconds
        post '/oauth/device', params: { user_code: @device_authorization['user_code'] }

        assert_redirected_to '/oauth/device'
        follow_redirect!
        assert_select '.alert', 'The user code is expired'
        assert_nil DeviceGrant.last.resource_owner_id
      end

      test 'POST /oauth/device with an expired user code responds to JSON requests with an error' do
        sign_in
        request_device_authorization

        travel 301.seconds
        post '/oauth/device', params: { user_code: @device_authorization['user_code'] }, as: :json

        assert_response :unprocessable_entity
        assert_equal({ 'errors' => ['The user code is expired'] }, response.parsed_body.to_h)
        assert_nil DeviceGrant.last.resource_owner_id
      end

      test 'POST /oauth/device with a valid user code authorizes the device and redirects back with a notice' do
        sign_in
        request_device_authorization

        post '/oauth/device', params: { user_code: @device_authorization['user_code'] }

        assert_redirected_to '/oauth/device'
        follow_redirect!
        assert_select '.alert', 'Device successfully authorized'

        device_grant = DeviceGrant.last
        assert_equal @user.id, device_grant.resource_owner_id
        assert_nil device_grant.user_code
      end

      test 'POST /oauth/device with a valid user code responds to JSON requests with no content' do
        sign_in
        request_device_authorization

        post '/oauth/device', params: { user_code: @device_authorization['user_code'] }, as: :json

        assert_response :no_content
        assert_equal @user.id, DeviceGrant.last.resource_owner_id
      end

      test 'POST /oauth/token returns an access token once the user has authorized the device' do
        request_device_authorization(scope: 'write')
        request_access_token
        assert_equal 'authorization_pending', response.parsed_body['error']

        sign_in
        post '/oauth/device', params: { user_code: @device_authorization['user_code'] }
        assert_redirected_to oauth_device_authorizations_index_url

        travel 6.seconds
        assert_difference -> { DeviceGrant.count }, -1 do
          request_access_token
        end

        assert_response :ok
        access_token = Doorkeeper::AccessToken.last
        assert_equal @user.id, access_token.resource_owner_id
        assert_equal @application.id, access_token.application_id
        assert_equal access_token.token, response.parsed_body['access_token']
        assert_equal 'Bearer', response.parsed_body['token_type']
        assert_equal 'write', response.parsed_body['scope']

        travel 6.seconds
        request_access_token
        assert_equal 'invalid_grant', response.parsed_body['error']
      end

      test 'deliberate CI failure' do
        flunk 'Deliberate failure to verify CI reporting on PR #1'
      end

      private

      def sign_in
        post '/sign_in', params: { user_id: @user.id }
        assert_response :no_content
      end

      def request_device_authorization(**params)
        post '/oauth/authorize_device', params: { client_id: @application.uid, **params }
        @device_authorization = response.parsed_body
      end

      def request_access_token(device_code: @device_authorization['device_code'])
        post '/oauth/token', params: {
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code:,
          client_id: @application.uid
        }
      end
    end
  end
end
