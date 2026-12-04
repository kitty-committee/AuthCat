cmake_minimum_required(VERSION 3.28.3)

if(NOT DEFINED AUTHCAT_CLIENT_BUILD OR NOT AUTHCAT_CLIENT_BUILD)

  find_package(jwt-cpp CONFIG REQUIRED)

  project(AuthCat-Server)

  add_subdirectory(libs)

  add_executable(AuthCat-Server src/server/main.cpp)

  target_sources(AuthCat-Server PUBLIC
  src/server/User.cpp
  src/server/auth.cpp
  src/server/auth_endpoint.cpp
  src/server/auth_grant.cpp
  src/server/token_endpoint.cpp
  src/server/access_tokens.cpp
  src/server/validate_access_token_endpoint.cpp
  src/server/user_data_endpoint.cpp
  src/server/util.cpp
  src/server/db.cpp
  src/server/html.cpp
  src/server/authenticate_request.cpp
  src/server/request_password_reset_endpoint.cpp
  src/server/password_reset_form_endpoint.cpp
  src/server/password_reset_endpoint.cpp
  src/server/oidc_userinfo_endpoint.cpp
  src/server/oidc_discovery_configuration_endpoint.cpp
  src/server/oidc_jwks_endpoint.cpp
)

  target_include_directories(AuthCat-Server PUBLIC
  include
  libs/bcrypt/include
  libs/apiserver/include
  libs/json/include
  libs/apiserver/libs/mysql/include
  libs/cryptorand
  libs/boost-mlp/include
  libs/lexbor/source
)

  target_link_libraries(AuthCat-Server PUBLIC
  apiserver
  bcrypt
  nlohmann_json::nlohmann_json
  cryptorand
  boost_multiprecision
  #lexbor-html
  #lexbor-dom
  lexbor
  jwt-cpp::jwt-cpp
)

  project(hashtest)
  add_executable(hashtest src/hashtest.cpp)
  target_include_directories(hashtest PUBLIC
    libs/bcrypt/include
  )
  target_link_libraries(hashtest PUBLIC
    bcrypt
  )

  project(regextest)
  add_executable(regextest src/regex_test.cpp)
  target_include_directories(regextest PUBLIC include)

  project(password_reset_all_users)
  add_executable(password_reset_all_users src/password_reset_all_users.cpp)
  target_include_directories(password_reset_all_users PUBLIC
  libs/apiserver/libs/mysql/include
  )
  target_link_directories(password_reset_all_users PUBLIC
    libs/apiserver/libs/mysql/lib64
  )
  target_link_libraries(password_reset_all_users PUBLIC
  mysqlcppconn
  )

else()

  project(AuthCat-Client)

  add_subdirectory(libs)

  add_library(AuthCat-Client STATIC
  src/client/auth.cpp
  src/client/User.cpp
  )

  target_include_directories(AuthCat-Client PUBLIC
  include
  libs/json/include
  libs/apiserver/libs/httplib
)

  target_link_libraries(AuthCat-Client PUBLIC
  nlohmann_json::nlohmann_json
)

endif()

