-- 0004: a provisioning credential may be bound to one federation provider, so users it creates are linked to that
-- provider's subject (their SCIM externalId) and can sign in through it immediately.

ALTER TABLE provisioning_tokens ADD COLUMN provider TEXT;
