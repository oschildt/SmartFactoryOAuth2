<?php

namespace OAuth2\Interfaces;

use SmartFactory\Interfaces\IInitable;

/**
 * Defines authenticated token issuance, verification and session revocation.
 *
 * @author Oleg Schildt
 */
interface IOAuthManager extends IInitable
{
    /**
     * Configures signing, verification, lifetimes and optional collaborators.
     * Each call replaces all settings. Failed initialization preserves the previous configuration.
     *
     * @param array{
     *     encryption_algorithm: 'HS256'|'HS384'|'HS512'|'RS256'|'RS384'|'RS512',
     *     secret_key?: string|null,
     *     public_key?: non-empty-string|null,
     *     private_key?: non-empty-string|null,
     *     pass_phrase?: string|null,
     *     access_token_ttl_minutes?: int<1, 525600>|numeric-string,
     *     refresh_token_ttl_days?: int<1, 3650>|numeric-string,
     *     token_storage?: ITokenStorage|null,
     *     user_authenticator?: IUserAuthenticator|null,
     *     issuer?: non-empty-string|null,
     *     audience?: non-empty-string|non-empty-list<non-empty-string>|null,
     *     key_id?: non-empty-string|null,
     *     verification_keys?: array<array-key, array{
     *         encryption_algorithm: 'HS256'|'HS384'|'HS512'|'RS256'|'RS384'|'RS512',
     *         secret_key?: string|null,
     *         public_key?: non-empty-string|null,
     *     }>
     * } $parameters
     * Settings for token signing, verification and session management. Identifiers are nonempty
     * UTF-8 strings of at most 4096 bytes without ASCII control characters.
     *
     * - $parameters["encryption_algorithm"] - the JWT algorithm. HS256, HS384 and HS512 use HMAC. RS256,
     *   RS384 and RS512 use RSA with keys of at least 2048 bits.
     *
     * - $parameters["secret_key"] - raw HMAC key bytes, required for HS256, HS384 and HS512.
     *   The minimum lengths are 32, 48 and 64 bytes, respectively.
     *
     * - $parameters["public_key"] - a readable local PEM file for the RSA verification key. Required if no private
     *   key is supplied. When supplied with a private key, both must belong to the same pair.
     *
     * - $parameters["private_key"] - a readable local PEM file for the RSA signing key. Required for RSA token
     *   issuance. Its public key is derived automatically when public_key is omitted.
     *
     * - $parameters["pass_phrase"] - the password for loading the RSA private key. Omission or null uses an empty string.
     *
     * - $parameters["access_token_ttl_minutes"] - the access-token lifetime in minutes, from 1 to 525600. Defaults to 10.
     *   Accepts an integer or a string of 1 to 10 decimal digits.
     *
     * - $parameters["refresh_token_ttl_days"] - the refresh-token lifetime in days, from 1 to 3650. Defaults to 14.
     *   Accepts an integer or a string of 1 to 10 decimal digits.
     *
     * - $parameters["token_storage"] - the session store used for issuance, refresh, revocation and server-side
     *   verification. Omission or null allows signature and claim verification offline.
     *
     * - $parameters["user_authenticator"] - the credential validator used by authenticateUser(). Omission or null
     *   leaves offline verification available.
     *
     * - $parameters["issuer"] - the issuer identifier included in issued tokens and required in verified tokens.
     *   Omission or null disables issuer matching.
     *
     * - $parameters["audience"] - one audience identifier or a nonempty list of audience identifiers. Issued tokens
     *   include the list with duplicates removed. Verified tokens must match at least one configured audience.
     *   Omission or null disables audience matching.
     *
     * - $parameters["key_id"] - the identifier of the active key, emitted as the JWT kid header and used to select the
     *   verification key. It must be distinct from the IDs in verification_keys. Defaults to null.
     *
     * - $parameters["verification_keys"] - additional verification keys indexed by identifier. Integer map keys are treated
     *   as strings. Defaults to an empty map. Each entry supports these settings.
     *
     *   - encryption_algorithm - the required algorithm for this key.
     *   - secret_key - the raw key bytes required for an HMAC entry, with the same minimum lengths as the active key.
     *   - public_key - the readable local RSA public-key PEM file required for an RSA entry.
     *
     * Configure both issuer and audience restrictions for production use.
     *
     * @return void
     * Publishes validated settings and parsed keys together.
     *
     * @throws \OAuth2\AuthSystemException
     * If a setting is unknown or invalid, a key cannot be loaded, a key has the wrong type or
     * strength, RSA keys do not form a pair, the active key ID is duplicated, or one key is
     * assigned to more than one algorithm.
     *
     * @author Oleg Schildt
     */
    public function init(array $parameters): void;

    /**
     * Authenticates credentials and creates a new session for the supplied client.
     *
     * @param array{
     *     client_id: non-empty-string,
     *     ...<string, mixed>
     * } $credentials
     * The credential map passed to the configured user authenticator.
     *
     * - $credentials["client_id"] - the client or device identifier bound to the new session. It must be a nonempty
     *   UTF-8 string of at most 4096 bytes without ASCII control characters.
     *
     * Other keys and their value types depend on the user authenticator.
     *
     * @param array<array-key, mixed> &$response
     * An output array whose contents are replaced after the session is committed. On failure, the
     * array retains its original contents. The committed response contains these keys.
     *
     * - $response["user_id"] - the authenticated user identifier as a string.
     *
     * - $response["client_id"] - the client identifier as a string.
     *
     * - $response["access_token"] - the compact signed access JWT.
     *
     * - $response["jwt_access_token"] - an alias for access_token.
     *
     * - $response["token_type"] - the string "Bearer".
     *
     * - $response["expires_in"] - the access-token lifetime as an integer number of seconds.
     *
     * - $response["access_token_expire"] - the integer Unix timestamp when the access token expires.
     *
     * - $response["refresh_token"] - the opaque refresh-token string.
     *
     * - $response["refresh_token_expire"] - the integer Unix timestamp when the refresh token expires.
     *
     * @return void
     * Publishes tokens only after authentication and successful persistence.
     *
     * @throws \OAuth2\MissingParametersException
     * If client_id or an authenticator-required credential is missing.
     *
     * @throws \OAuth2\InvalidCredentialsException
     * If the authenticator rejects credentials or client_id has an invalid type.
     *
     * @throws \OAuth2\InvalidTokenException
     * If the client or returned user identifier is invalid.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, the authenticator, signing or storage is unavailable.
     *
     * @throws \Exception
     * If the authenticator identity backend or storage fails.
     *
     * @author Oleg Schildt
     */
    public function authenticateUser(array $credentials, array &$response): void;

    /**
     * Atomically consumes a refresh token and replaces its session tokens.
     *
     * @param ?string $refresh_token
     * The current refresh token.
     *
     * @param ?string $user_id
     * The user identifier bound to the token.
     *
     * @param ?string $client_id
     * The client identifier bound to the token.
     *
     * @param array<array-key, mixed> &$response
     * An output array whose contents are replaced after the session is committed.
     * It receives the same fields documented by IOAuthManager::authenticateUser(). On failure, the
     * array retains its original contents.
     *
     * @return void
     * Rotates the token once. Reuse revokes its matching active token family.
     *
     * @throws \OAuth2\MissingParametersException
     * If a required argument is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If an argument is invalid, the token is unknown, or reuse is detected.
     *
     * @throws \OAuth2\TokenExpiredException
     * If the refresh token has reached its expiration time.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, signing, random generation or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot complete its operation.
     *
     * @author Oleg Schildt
     */
    public function refreshTokens(?string $refresh_token, ?string $user_id, ?string $client_id, array &$response): void;

    /**
     * Verifies JWT encoding, signature, claims and optionally its stored session.
     *
     * @param ?string $jwt_access_token
     * The signed access JWT.
     *
     * @param bool $check_on_server
     * Whether to enforce server-side revocation. Offline verification cannot observe logout or
     * refresh-token reuse immediately.
     *
     * @return array<string, mixed>
     * Returns validated claims; failures throw and never return false.
     *
     * @throws \OAuth2\MissingParametersException
     * If the JWT is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If encoding, signature, claims or the stored session are invalid.
     *
     * @throws \OAuth2\TokenExpiredException
     * If the JWT or stored access token has reached its expiration time.
     *
     * @throws \OAuth2\AuthSystemException
     * If initialization or a required cryptographic or storage service fails.
     *
     * @throws \Exception
     * If storage cannot check the session.
     *
     * @author Oleg Schildt
     */
    public function verifyJwtAccessToken(?string $jwt_access_token, bool $check_on_server = true): array;

    /**
     * Checks a refresh token without extending its expiry or rotating it.
     *
     * @param ?string $refresh_token
     * The current refresh token.
     *
     * @param ?string $user_id
     * The user identifier bound to it.
     *
     * @param ?string $client_id
     * The client identifier bound to it.
     *
     * @return void
     * Returns for a matching unexpired token; detected reuse revokes its family.
     *
     * @throws \OAuth2\MissingParametersException
     * If a required argument is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If an argument is invalid, the token is unknown, or reuse is detected.
     *
     * @throws \OAuth2\TokenExpiredException
     * If the refresh token has reached its expiration time.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, signing, random generation or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot complete its operation.
     *
     * @author Oleg Schildt
     */
    public function verifyRefreshToken(?string $refresh_token, ?string $user_id, ?string $client_id): void;

    /**
     * Atomically authorizes revocation using a current refresh token.
     *
     * @param ?string $user_id
     * The user owning the sessions.
     *
     * @param ?string $client_id
     * The client used to authorize the operation.
     *
     * @param ?string $refresh_token
     * A current refresh token bound to this exact user/client pair.
     *
     * @return void
     * Revokes all sessions of this user.
     *
     * @throws \OAuth2\MissingParametersException
     * If a required argument is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If an argument is invalid, the token is unknown, or reuse is detected.
     *
     * @throws \OAuth2\TokenExpiredException
     * If the refresh token has reached its expiration time.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, signing, random generation or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot complete its operation.
     *
     * @author Oleg Schildt
     */
    public function invalidateUser(?string $user_id, ?string $client_id, ?string $refresh_token): void;

    /**
     * Atomically authorizes revocation using a current refresh token.
     *
     * @param ?string $user_id
     * The user owning the sessions.
     *
     * @param ?string $client_id
     * The client used to authorize the operation.
     *
     * @param ?string $refresh_token
     * A current refresh token bound to this exact user/client pair.
     *
     * @return void
     * Revokes only this user/client session; other users with the same client_id are preserved.
     *
     * @throws \OAuth2\MissingParametersException
     * If a required argument is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If an argument is invalid, the token is unknown, or reuse is detected.
     *
     * @throws \OAuth2\TokenExpiredException
     * If the refresh token has reached its expiration time.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, signing, random generation or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot complete its operation.
     *
     * @author Oleg Schildt
     */
    public function invalidateClient(?string $user_id, ?string $client_id, ?string $refresh_token): void;

    /**
     * Revokes a session identified by a correctly signed JWT, including an expired JWT.
     *
     * @param ?string $jwt_access_token
     * The signed token whose opaque access ID identifies the session.
     *
     * @return void
     * Removes the matching access/refresh pair; already absent records are ignored.
     *
     * @throws \OAuth2\MissingParametersException
     * If the JWT is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If its signature, format or session claims are invalid.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration, cryptographic verification or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot persist revocation.
     *
     * @author Oleg Schildt
     */
    public function invalidateJwtAccessToken(?string $jwt_access_token): void;

    /**
     * Revokes a session by possession of a current or previously consumed refresh token.
     *
     * @param ?string $refresh_token
     * The nonempty refresh token identifying the family; it need not be unexpired.
     *
     * @return void
     * Removes its active token family. Unknown tokens are ignored for idempotent revocation.
     *
     * @throws \OAuth2\MissingParametersException
     * If the refresh token is null or empty.
     *
     * @throws \OAuth2\InvalidTokenException
     * If the token contains invalid characters or exceeds the size limit.
     *
     * @throws \OAuth2\AuthSystemException
     * If configuration or storage access fails.
     *
     * @throws \Exception
     * If the storage collaborator cannot persist revocation.
     *
     * @author Oleg Schildt
     */
    public function invalidateRefreshToken(?string $refresh_token): void;
} // IOAuthManager
