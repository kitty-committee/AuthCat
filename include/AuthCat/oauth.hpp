/**
 * @file oauth.hpp
 */

#ifndef _OAUTH
#define _OAUTH

#include "auth.hpp"
#include "jdbc/cppconn/connection.h"
#include <api/api.hpp>
#include <cstdint>
#include <httplib.h>
#include <memory>

#define OAUTH_LOGIN_PAGE_PATH "Assets/html/login.html"
#define OAUTH_LOGIN_PAGE_NAME "login.html"
#define OAUTH_LOGIN_REQUEST_INVALID_PAGE_PATH                                  \
  "Assets/html/login_request_invalid.html"
#define OAUTH_PASSWORD_RESET_PATH "password-reset.html"
#define OAUTH_DB_NAME "SSO"
#define OAUTH_POST_PASSWORD_RESET_LOGIN_CLIENT_ID                              \
  "112336d2-a46a-11f1-971d-6c4b902e"

namespace nathcat {
namespace auth {

struct client {
  int app;
  std::string id;
  std::string redirectionUri;
  std::string password;
  std::string name;
};

namespace util {

extern std::regex client_auth_regex;
extern std::regex client_auth_b64_regex;
extern std::regex bearer_token_auth_regex;

extern std::string jwt_rsa_public;
extern std::string jwt_rsa_private;

/**
 * @brief Read the contents of a file
 */
std::string read_file(std::string path);

/**
 * @brief Get client app information from the DB
 */
struct client get_client(std::unique_ptr<sql::Connection> &db, std::string id);

uint64_t epoch_time();

} // namespace util

User authenticate_request(const httplib::Request &req);

/**
 * @brief User authentication endpoint handler
 */
void auth_endpoint(const httplib::Request &req, httplib::Response &res);

/**
 * @brief Handles authentication form
 */
void auth_form_endpoint(const httplib::Request &req, httplib::Response &res);

/**
 * @brief Handles requests to the token endpoint, i.e. validates and grants
 * access tokens.
 */
void token_endpoint(const httplib::Request &req, httplib::Response &res);

/**
 * @brief Determine the validity of an access token and if valid, return
 * information on its access scope.
 */
void validate_access_token_endpoint(const httplib::Request &req,
                                    httplib::Response &res);

void request_password_reset_endpoint(const httplib::Request &req,
                                     httplib::Response &res);

void password_reset_form_endpoint(const httplib::Request &req,
                                  httplib::Response &res);

void password_reset_endpoint(const httplib::Request &req,
                             httplib::Response &res);

/**
 * @brief Gets user data from the DB based on an access token.
 */
void user_data_endpoint(const httplib::Request &req, httplib::Response &res);

void oidc_userinfo_endpoint(const httplib::Request &req,
                            httplib::Response &res);

void oidc_discovery_configuration_endpoint(const httplib::Request &req,
                                           httplib::Response &res);

void oidc_jwks_endpoint(const httplib::Request &req, httplib::Response &res);
} // namespace auth
} // namespace nathcat

#endif
