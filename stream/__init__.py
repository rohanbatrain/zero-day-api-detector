"""Phase 4: Kafka-based ingestion.

kafka_consumer.py -> absorbs high-throughput mirror events and forwards them
                     to the Phase 2 scoring service
producer.py       -> publishes recorded traffic for local end-to-end testing
"""
