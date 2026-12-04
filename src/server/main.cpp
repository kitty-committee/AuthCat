
#include "AuthCat/auth.hpp"
#include <AuthCat/oauth.hpp>
#include <httplib.h>

void test(const httplib::Request &req, httplib::Response &res) {
  std::cout << "Test got request" << std::endl;

  res.status = httplib::OK_200;
  res.set_content("thank you :3", "text/plain");
  return;
}

int main() {
  // Get the server config
  nathcat::auth::serverConfig =
      nathcat::auth::getConfig<struct nathcat::auth::ServerConfig>(
          "Assets/server_conf.json");

  // Init RNG
  cryptorand_init(nathcat::auth::rng);

  // Set up server endpoints
  nathcat::api::Server s;
  s.registerEndpoints(
      {{"/auth", {nathcat::auth::auth_endpoint, nullptr}},
       {"/auth/form", {nullptr, nathcat::auth::auth_form_endpoint}},
       {"/token", {nullptr, nathcat::auth::token_endpoint}},
       {"/token/validate",
        {nathcat::auth::validate_access_token_endpoint, nullptr}},
       {"/user", {nathcat::auth::user_data_endpoint, nullptr}},
       {"/oidc/user", {nathcat::auth::oidc_userinfo_endpoint, nullptr}},
       {"/reset-password/request",
        {nullptr, nathcat::auth::request_password_reset_endpoint}},
       {"/reset-password",
        {nathcat::auth::password_reset_form_endpoint, nullptr}},
       {"/reset-password/reset",
        {nullptr, nathcat::auth::password_reset_endpoint}}});

  s.registerEndpoint({"/test", {test, nullptr}});

  std::cout << "Server is ready and running on port "
            << nathcat::auth::serverConfig.port << std::endl;
  // Start server
  bool r = s.listen("0.0.0.0", nathcat::auth::serverConfig.port);

  std::cout << "Finished with return value " << r << std::endl;
  return 0;
}
