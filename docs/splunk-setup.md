# Splunk setup

1. Generate the CSV from the repository root with the Python log generator.
2. Import data/authentication_logs.csv into Splunk using the authwatch index and the authwatch:authentication source type.
3. Set the timestamp column as Splunk's _time field so time charts and hourly detections use the event time.
4. Confirm that Splunk extracts timestamp, username, source_ip, country, event_type, status, device, and attack_type from the CSV headers.

The attack_type field records the generator's ground truth and is available for validating results.
