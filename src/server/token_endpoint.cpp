#include "AuthCat/auth.hpp"
#include "api/sql.hpp"
#include "bcrypt.h"
#include "jdbc/cppconn/exception.h"
#include "jdbc/cppconn/prepared_statement.h"
#include "jdbc/cppconn/resultset.h"
#include <AuthCat/access_tokens.hpp>
#include <AuthCat/auth_grant.hpp>
#include <AuthCat/oauth.hpp>
#include <boost/multiprecision/cpp_int.hpp>
#include <httplib.h>
#include <jwt-cpp/jwt.h>
#include <regex>
#include <sstream>
using namespace nathcat::auth;
using namespace boost::multiprecision;

std::string base64Decoder(std::string encoded) {
  std::string base64_chars =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string decoded;
  std::vector<int> T(256, -1);
  for (int i = 0; i < 64; i++)
    T[base64_chars[i]] = i;

  int val = 0, valb = -8;
  for (char c : encoded) {
    if (T[c] == -1)
      break;
    val = (val << 6) + T[c];
    valb += 6;
    if (valb >= 0) {
      decoded.push_back(char((val >> valb) & 0xFF));
      valb -= 8;
    }
  }
  return decoded;
}

void nathcat::auth::token_endpoint(const httplib::Request &req,
                                   httplib::Response &res) {
  if (!req.has_param("grant_type") || !req.has_param("code") ||
      req.get_param_value("grant_type").compare("authorization_code") != 0) {
    res.status = httplib::StatusCode::BadRequest_400;
    res.set_content("{\"error\":\"invalid_request\", \"description\": "
                    "\"Missing parameter or invalid grant_type\"}",
                    "application/json");
    return;
  }

  std::string client_username, client_password;

  if (req.has_header("Authorization")) {
    std::string auth_header = req.get_header_value("Authorization");
    std::smatch auth_match;

    // If the client credentials are encoded in base64, decode them and continue
    // with the authentication
    if (std::regex_match(auth_header, auth_match,
                         util::client_auth_b64_regex)) {
      std::string b64 = auth_match[1];
      auth_header = base64Decoder(b64);
    }

    // The authorization header supplied is of the wrong format, respond with an
    // bad request error
    if (!std::regex_match(auth_header, auth_match, util::client_auth_regex)) {

      res.status = httplib::StatusCode::BadRequest_400;
      res.set_content("{\"error\":\"invalid_request\", \"description\": "
                      "\"Authorization header is of the wrong format\"}",
                      "application/json");
      return;
    } else {
      client_username = auth_match[1];
      client_password = auth_match[2];
    }
  } else {
    // The client credentials must have been supplied in seperate POST
    // parameters, client_id and client_secret

    if (!req.has_param("client_id") || !req.has_param("client_secret")) {
      res.status = httplib::StatusCode::BadRequest_400;
      res.set_content("{\"error\":\"invalid_request\", \"description\": "
                      "\"Missing client parameters\"}",
                      "application/json");
      return;
    }

    client_username = req.get_param_value("client_id");
    client_password = req.get_param_value("client_secret");
  }

  // Attempt to open a connection to the database
  std::unique_ptr<sql::Connection> db;
  try {
    db = std::unique_ptr<sql::Connection>{nathcat::auth::driver->connect(
        auth::serverConfig.dbUrl, auth::serverConfig.dbUsername,
        auth::serverConfig.dbPassword)};
    db->setSchema(OAUTH_DB_NAME);
  } catch (sql::SQLException &e) {
    std::cerr << "Couldn't connect to MySQL DB." << std::endl;
    std::string c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  }

  // Get the client information
  struct client client;
  try {
    client = util::get_client(db, client_username);
  } catch (NotFound &e) {
    // The client could not be found in the DB
    res.status = httplib::StatusCode::Unauthorized_401;
    res.set_content("{\"error\": \"invalid_client\"}", "application/json");
    res.set_header("WWW-Authenticate", "Basic");
    return;
  }

  // Validate the client's password, if invalid, respond with an invalid_client
  // error
  if (!bcrypt::validatePassword(client_password, client.password)) {
    res.status = httplib::StatusCode::Unauthorized_401;
    res.set_content("{\"error\": \"invalid_client\"}", "application/json");
    res.set_header("WWW-Authenticate", "Basic");
    return;
  }

  // At this point the client has been verified.
  // We must now verify the auth grant token
  uint128_t code_int = 0;
  std::istringstream(req.get_param_value("code")) >> std::hex >> code_int;
  AuthGrant grant = *((AuthGrant *)&code_int);

  if (!util::validate_auth_grant(db, grant, client.id)) {
    res.status = httplib::StatusCode::BadRequest_400;
    res.set_content("{\"error\":\"invalid_grant\"}", "application/json");
    return;
  }

  // Auth grant has been validated at this point, we must now create
  // an access token and serve it to the client.
  AccessToken access_token = create_access_token(grant);
  int user;

  try {
    std::unique_ptr<sql::PreparedStatement> pStmt{
        db->prepareStatement("INSERT INTO AccessTokens (`grant`, `token`, "
                             "`timeIssued`) VALUES (?, ?, ?)")};

    pStmt->setInt(1, access_token.grant_token);
    pStmt->setInt64(2, access_token.token);
    pStmt->setInt64(3, access_token.timeIssued);

    pStmt->executeUpdate();
    pStmt->close();

    // Select the user linked to the grant, for use in the JWT subject
    pStmt = std::unique_ptr<sql::PreparedStatement>{db->prepareStatement(
        "SELECT `user` FROM `AuthGrants` WHERE `token` = ?")};

    pStmt->setInt(1, access_token.grant_token);

    std::unique_ptr<sql::ResultSet> rs{pStmt->executeQuery()};
    pStmt->close();
    rs->next();
    user = rs->getInt("user");
    rs->close();

  } catch (sql::SQLException &e) {
    std::cerr << "Failed to insert access token into DB." << std::endl
              << e.what() << std::endl;
    std::string c = "500 - Internal error";
    res.status = httplib::StatusCode::InternalServerError_500;
    res.set_content(c, "text/plain");
    return;
  }

  // Create an ID token, in line with OpenID connect specification
  std::string token =
      jwt::create()
          .set_issuer(serverConfig.oidcIssuer)
          .set_subject(std::to_string(user))
          .set_audience({client.id})
          .set_expires_in(std::chrono::seconds(ACCESS_TOKEN_EXPIRY_TIME))
          .set_issued_at(std::chrono::system_clock::now())
          .sign(jwt::algorithm::rs256{util::jwt_rsa_public,
                                      util::jwt_rsa_private});

  // Access token has been generated and successfully inserted into
  // the DB, we must now serve it to the client.
  std::ostringstream os;
  os << std::hex << access_token.token;

  res.status = httplib::StatusCode::OK_200;
  res.set_header("Cache-Control", "no-store");
  res.set_header("Pragma", "no-cache");
  res.set_content(nlohmann::json{{"access_token", os.str()},
                                 {"token_type", "Bearer"},
                                 {"expires_in", ACCESS_TOKEN_EXPIRY_TIME},
                                 {"id_token", token}}
                      .dump(),
                  "application/json");
}
