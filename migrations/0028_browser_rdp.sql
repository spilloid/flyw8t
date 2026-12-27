CREATE TABLE browser_rdp_connections (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    gateway_url text NOT NULL,
    client_id text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 256)
);
