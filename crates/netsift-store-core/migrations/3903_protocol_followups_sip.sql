-- Reason phrase of a SIP status (task P7.8, range 3900-3999).
--
-- A status was shown with the smallest of its reason phrases (`min(reason)`): one server answering
-- `486 Busy Here` and another `486 Busy` showed `Busy` whatever their counts. It is now the phrase
-- of the latest response with a phrase (ties: the greatest phrase), which is what the capture says
-- last and stays composable over the counters by time bucket: each bucket keeps the time of its
-- phrase (`reason_ts`), the latest bucket wins. The step `sip` takes version 3 and fills it.
ALTER TABLE sip_bucket_statuses ADD COLUMN reason_ts INTEGER;
DROP INDEX sip_bucket_statuses_bucket;
CREATE INDEX sip_bucket_statuses_bucket
    ON sip_bucket_statuses (width, bucket, status, reason, messages, reason_ts);
