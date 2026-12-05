# frozen_string_literal: true

# Minimal sign in for the dummy application: the Doorkeeper
# `resource_owner_authenticator` reads the user from `session[:user_id]`.
class SessionsController < ApplicationController
  def new
    render plain: 'Needs sign in.'
  end

  def create
    session[:user_id] = User.find(params[:user_id]).id
    head :no_content
  end
end
