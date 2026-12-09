-- Track real inserts and deletes in the same transaction as Better Auth's user row.
-- An atomic UPDATE on one row serializes otherwise independent signup requests.
LOCK TABLE identity."user" IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE identity.hosted_signup_capacity (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  account_limit integer CHECK (account_limit > 0),
  occupied integer NOT NULL CHECK (occupied >= 0)
);

INSERT INTO identity.hosted_signup_capacity (occupied) SELECT count(*) FROM identity."user";

CREATE FUNCTION identity.update_hosted_signup_occupancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    UPDATE identity.hosted_signup_capacity
       SET occupied = occupied + 1
     WHERE account_limit IS NULL OR occupied < account_limit;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Hosted beta account capacity has been reached' USING ERRCODE = '23514',
        CONSTRAINT = 'hosted_signup_capacity_limit';
    END IF;
  ELSE
    UPDATE identity.hosted_signup_capacity SET occupied = occupied - 1;
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER user_signup_capacity AFTER INSERT OR DELETE ON identity."user"
FOR EACH ROW EXECUTE FUNCTION identity.update_hosted_signup_occupancy();

CREATE FUNCTION identity.configure_hosted_signup_capacity(max_accounts integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF max_accounts IS NULL OR max_accounts < 1 THEN
    RAISE EXCEPTION 'A positive hosted account limit is required';
  END IF;
  UPDATE identity.hosted_signup_capacity SET account_limit = max_accounts;
END $$;
REVOKE ALL ON FUNCTION identity.update_hosted_signup_occupancy() FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.configure_hosted_signup_capacity(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.configure_hosted_signup_capacity(integer) TO sentinel_app;
