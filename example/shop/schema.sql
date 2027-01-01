CREATE TABLE devices (
  id            BIGINT PRIMARY KEY,
  public_key    VARCHAR(255) NOT NULL,
  signature     VARCHAR(512) NOT NULL
);
CREATE TABLE webhooks (
  id                 BIGINT PRIMARY KEY,
  webhook_signature  VARCHAR(64) NOT NULL   -- HMAC, so quantum computers don't matter here
);
