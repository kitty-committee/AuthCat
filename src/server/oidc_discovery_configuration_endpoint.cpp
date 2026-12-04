#include <AuthCat/oauth.hpp>
#include <httplib.h>

void nathcat::auth::oidc_discovery_configuration_endpoint(
    const httplib::Request &req, httplib::Response &res) {
  res.status = httplib::StatusCode::OK_200;
  res.set_content(util::read_file("Assets/oidc.json"), "application/json");
}
