#include <AuthCat/auth.hpp>
#include <AuthCat/oauth.hpp>
#include <httplib.h>
using namespace nathcat::auth;

void nathcat::auth::oidc_userinfo_endpoint(const httplib::Request &req,
                                           httplib::Response &res) {
  User u;
  try {
    u = authenticate_request(req);
  } catch (sql::SQLException &e) {
    std::cerr << "MySQL Exception: " << e.what() << std::endl;
    std::string c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  } catch (AuthFailed &e) {
    res.status = httplib::StatusCode::Unauthorized_401;
    return;
  }

  res.status = httplib::StatusCode::OK_200;

  std::string pfpPath = serverConfig.oidcPfpRoot;
  pfpPath = pfpPath.append("/").append(u.pfpPath);

  res.set_content(nlohmann::json{{"sub", std::to_string(u.id)},
                                 {"nickname", u.username},
                                 {"name", u.fullName},
                                 {"picture", pfpPath},
                                 {"email", u.email}}
                      .dump(),
                  "application/json");
}
