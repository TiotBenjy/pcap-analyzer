-- Stable order of the SSDP devices on equal counts (task P7.8, range 3900-3999).
--
-- The device list was ordered by (message_count DESC, rowid): the rowid of a device is the order
-- of its first upsert, which depends on the shards, so two devices with as many messages could
-- swap from one import of a capture to the next. They are now ordered by their key, `uuid || ' '
-- || ip` (the keyset tie-breaker of `devices_page`), covered by this index.
DROP INDEX ssdp_devices_count;
CREATE INDEX ssdp_devices_count ON ssdp_devices (message_count, (uuid || ' ' || ip));
