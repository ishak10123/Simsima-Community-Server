CREATE TABLE upload_usage (
  owner INTEGER NOT NULL, day INTEGER NOT NULL, attempts INTEGER NOT NULL,
  PRIMARY KEY (owner,day)
);
