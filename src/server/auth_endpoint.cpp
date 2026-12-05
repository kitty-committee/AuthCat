#include "AuthCat/db/Credentials.hpp"
#include "AuthCat/html.hpp"
#include "jdbc/cppconn/connection.h"
#include "jdbc/cppconn/exception.h"
#include "jdbc/cppconn/prepared_statement.h"
#include <AuthCat/auth.hpp>
#include <AuthCat/auth_grant.hpp>
#include <AuthCat/oauth.hpp>
#include <boost/multiprecision/cpp_int.hpp>
#include <cstdint>
#include <httplib.h>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
using namespace boost::multiprecision;

void printBytes(uint8_t *b, int n) {
  for (int i = 0; i < n; i++) {
    for (int j = 0; j < 8; j++) {
      std::cout << (((*b) & (1 << j)) >> j);
    }
    b++;
    std::cout << " ";
  }
}

void nathcat::auth::auth_endpoint(const httplib::Request &req,
                                  httplib::Response &res) {
  std::string c;

  // Attempt to open a connection to the database
  std::unique_ptr<sql::Connection> db;
  try {
    db = std::unique_ptr<sql::Connection>{nathcat::auth::driver->connect(
        auth::serverConfig.dbUrl, auth::serverConfig.dbUsername,
        auth::serverConfig.dbPassword)};
    db->setSchema(OAUTH_DB_NAME);
  } catch (sql::SQLException &e) {
    std::cerr << "Couldn't connect to MySQL DB." << std::endl;
    c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  }

  // Get query params
  if (!req.has_param("response_type") || !req.has_param("client_id")) {
    // Serve warning
    std::cerr << "Request is invalid" << std::endl;
    c = util::read_file(OAUTH_LOGIN_REQUEST_INVALID_PAGE_PATH);
    res.status = httplib::StatusCode::OK_200;
    res.set_content(c, "text/html");
    return;
  }

  try {

    // Validate client_id
    std::string client_id = req.get_param_value("client_id");
    struct client client;

    try {
      client = nathcat::auth::util::get_client(db, client_id);
    } catch (nathcat::auth::NotFound &e) {
      // Don't allow the user to login
      std::cerr << "Could not find client record" << std::endl;
      c = util::read_file(OAUTH_LOGIN_REQUEST_INVALID_PAGE_PATH);
      res.status = httplib::StatusCode::OK_200;
      res.set_content(c, "text/html");
      return;
    }

    // Serve login page
    c = nathcat::html::parse_templated_html(
        std::string(AUTHCAT_HTML_ROOT).append(OAUTH_LOGIN_PAGE_NAME),
        std::unordered_map<std::string, std::string>{
            {"client_id", client.id},
            {"client_name", client.name},
            {"client_redirection_uri", req.has_param("redirect_uri")
                                           ? req.get_param_value("redirect_uri")
                                           : client.redirectionUri}});

    res.status = httplib::StatusCode::OK_200;
    res.set_content(c, "text/html");
  } catch (std::exception &e) {
    std::cerr << e.what() << std::endl;
    throw e;
  }
}

void nathcat::auth::auth_form_endpoint(const httplib::Request &req,
                                       httplib::Response &res) {
  if (!req.has_param("client_id") || !req.has_param("username") ||
      !req.has_param("password")) {
    res.status = httplib::StatusCode::BadRequest_400;
    res.set_content("{\"error\":\"invalid_request\"}", "application/json");
    return;
  }

  std::string c;

  // Attempt to open a connection to the database
  std::unique_ptr<sql::Connection> db;
  try {
    db = std::unique_ptr<sql::Connection>{nathcat::auth::driver->connect(
        auth::serverConfig.dbUrl, auth::serverConfig.dbUsername,
        auth::serverConfig.dbPassword)};
    db->setSchema(OAUTH_DB_NAME);
  } catch (sql::SQLException &e) {
    std::cerr << "Couldn't connect to MySQL DB." << std::endl;
    c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  }

  struct client client = util::get_client(db, req.get_param_value("client_id"));
  std::string username = req.get_param_value("username");
  std::string password = req.get_param_value("password");

  // Extract scope parameters
  struct Scope scope = {true, false};
  if (req.has_param("scope")) {
    std::string scopeString = req.get_param_value("scope");
    std::stringstream ss(scopeString);

    std::string param;
    while (ss >> param) {
      if (param == "allResources") {
        scope.allResources = true;
      } else if (param == "openid") {
        scope.openid = true;
      }
    }
  }

  // Authenticate the user
  nathcat::auth::User user;
  try {
    Credentials creds{username, password};
    user = authenticate(db, creds);
  } catch (AuthFailed &e) {
    std::cerr << "Failed to authenticate user" << std::endl;
    res.status = httplib::StatusCode::Found_302;
    res.set_header("Location",
                   client.redirectionUri.append("?error=access_denied"));
    return;
  }

  // Authentication successful, create a auth grant and return it
  nathcat::auth::AuthGrant grantCode = create_auth_grant(user.id, scope);

  // Insert the new auth code into the DB
  try {
    std::unique_ptr<sql::PreparedStatement> stmt{db->prepareStatement(
        "INSERT INTO AuthGrants (`token`, `client`, "
        "`user`, `scope`, `timeIssued`) values (?, ?, ?, ?, ?)")};

    stmt->setInt(1, grantCode.token);
    stmt->setString(2, client.id);
    stmt->setInt(3, user.id);
    stmt->setInt64(4, grantCode.scope);
    stmt->setInt64(5, grantCode.timeIssued);

    stmt->executeUpdate();
    stmt->close();
  } catch (sql::SQLException &e) {
    std::cerr << "Failed to insert auth grant into DB." << std::endl;
    c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  }

  uint128_t grantCode_int = (uint128_t) * ((uint128_t *)&grantCode);

  std::ostringstream os;
  os << std::hex << grantCode_int;
  std::string codeParam = "?code=";
  codeParam.append(os.str());

  std::string stateParam = "";
  if (req.has_param("state")) {
    stateParam = "&state=";
    stateParam.append(req.get_param_value("state"));
  }

  std::string redirect_uri =
      client.redirectionUri.append(codeParam).append(stateParam);

  if (req.has_param("redirect_uri")) {
    redirect_uri = req.get_param_value("redirect_uri")
                       .append(codeParam)
                       .append(stateParam);
  }

  res.status = httplib::StatusCode::Found_302;
  res.set_header("Location", redirect_uri);
}
