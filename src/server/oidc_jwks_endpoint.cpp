#include <AuthCat/oauth.hpp>

void nathcat::auth::oidc_jwks_endpoint(const httplib::Request &req,
                                       httplib::Response &res) {
  res.status = httplib::StatusCode::OK_200;
  res.set_content(util::read_file("Assets/jwks.json"), "application/json");
}
