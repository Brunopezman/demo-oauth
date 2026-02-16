# OAuth2 Ecosystem Demo - Spring Boot 3.x

This repository contains a complete OAuth2 implementation using **Spring Authorization Server**. It demonstrates the interactions between an Identity Provider, a Client Application, and a Protected Resource.

## 🏗️ Project Architecture

The monorepo is structured into three main components:

* **oauth-server (Port 9000):** The Authorization Server. It handles user authentication, manages registered clients, and issues signed JWTs.
* **resource-server (Port 8081):** The API. It hosts protected data and validates incoming Bearer tokens against the Authorization Server's public keys (JWKS).
* **oauth-client (Port 8080):** The Client Application. It initiates the `authorization_code` flow and acts as the bridge between the user and the servers.

## 🚀 Execution Order

To ensure all security contexts and discovery endpoints are available, start the services in this specific order:

1.  **Identity Provider:** `cd oauth-server && ./mvnw spring-boot:run`
2.  **Protected API:** `cd resource-server && ./mvnw spring-boot:run`
3.  **Client Web App:** `cd oauth-client && ./mvnw spring-boot:run`

---

## 🧪 Testing with Postman

Since the flow is fully functional, you can use Postman's built-in OAuth 2.0 helper to automate token retrieval and testing.

### 1. Configure the Request
Create a new request to your Resource Server: `GET http://127.0.0.1:8081/resources/user`.

### 2. Authorization Setup
In the **Authorization** tab, select **Type: OAuth 2.0** and fill in the "Configure New Token" section:

| Field | Value |
| :--- | :--- |
| **Grant Type** | Authorization Code |
| **Callback URL** | `http://127.0.0.1:8080/authorized` |
| **Auth URL** | `http://127.0.0.1:9000/oauth2/authorize` |
| **Access Token URL** | `http://127.0.0.1:9000/oauth2/token` |
| **Client ID** | `oauth-client` |
| **Client Secret** | `your-client-secret` |
| **Scope** | `openid profile read write` |



### 3. Usage
Click **"Get New Access Token"**. Postman will open a login window. Use your `inMemory` credentials. Once the token is generated, click **"Use Token"**. Postman will automatically add the `Authorization: Bearer <JWT>` header to all your calls.

---

## 🔍 JWT Inspection
You can copy the generated `access_token` and paste it into [jwt.io](https://jwt.io). 
* **Header:** Verify the algorithm (`RS256`).
* **Payload:** Check the `sub` (subject), `aud` (audience), and the `scope` list to ensure the permissions are correctly mapped.
