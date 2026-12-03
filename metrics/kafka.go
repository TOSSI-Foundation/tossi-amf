// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	mi "github.com/TOSSI-Foundation/Tossi-libs/util/metricinfo"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/segmentio/kafka-go"
)

type Writer struct {
	kafkaWriter *kafka.Writer
}

var StatWriter Writer

func InitialiseKafkaStream(config *factory.Configuration) error {
	if !*config.KafkaInfo.EnableKafka {
		logger.KafkaLog.Warnw("Kafka is disabled")
		return nil
	}

	brokerUrl := "kafka:9092"
	topicName := "tossi-data-source-amf"

	if config.KafkaInfo.BrokerUri != "" && config.KafkaInfo.BrokerPort != 0 {
		brokerUrl = fmt.Sprintf("%s:%d", config.KafkaInfo.BrokerUri, config.KafkaInfo.BrokerPort)
	}

	logger.KafkaLog.Debugw("Initialise kafka broker url", "broker_url", brokerUrl)

	if config.KafkaInfo.Topic != "" {
		topicName = config.KafkaInfo.Topic
	}

	logger.KafkaLog.Debugw("Initialise kafka Topic", "topic_name", topicName)

	producer := kafka.Writer{
		Addr:                   kafka.TCP(brokerUrl),
		Topic:                  topicName,
		AllowAutoTopicCreation: true,
		// Hash routes same-key messages to the same partition, keeping this subscriber's Add before its
		// later Mod/Del events; keyless messages fall back to round robin.
		Balancer:     &kafka.Hash{},
		BatchTimeout: 10 * time.Millisecond,
	}

	StatWriter = Writer{
		kafkaWriter: &producer,
	}

	logger.KafkaLog.Debugw("Initialising kafka stream with url", "broker_url", brokerUrl, "topic_name", topicName)
	return nil
}

func GetWriter() Writer {
	return StatWriter
}

func (writer Writer) SendMessage(message []byte) error {
	return writer.sendMessage(kafka.Message{Value: message})
}

// SendMessageWithKey sends a message keyed for partition-stable, per-key ordering (see Hash balancer above).
func (writer Writer) SendMessageWithKey(key, message []byte) error {
	return writer.sendMessage(kafka.Message{Key: key, Value: message})
}

func (writer Writer) sendMessage(msg kafka.Message) error {
	if err := writer.kafkaWriter.WriteMessages(context.Background(), msg); err != nil {
		logger.KafkaLog.Errorw("Kafka send message write failed", "error", err)
		return err
	}
	return nil
}

func (writer Writer) PublishUeCtxtEvent(ctxt mi.CoreSubscriber, op mi.SubscriberOp) error {
	smKafkaEvt := mi.MetricEvent{
		EventType:      mi.CSubscriberEvt,
		SubscriberData: mi.CoreSubscriberData{Subscriber: ctxt, Operation: op},
	}
	msg, err := json.Marshal(smKafkaEvt)
	if err != nil {
		logger.KafkaLog.Errorw("Publishing ue context event failed", "error", err)
		return err
	}
	logger.KafkaLog.Debugw("Publishing ue context event", "message", string(msg))
	// Key by IMSI so this subscriber's events stay on one partition and keep their order.
	return StatWriter.SendMessageWithKey([]byte(ctxt.Imsi), msg)
}

func (writer Writer) PublishNfStatusEvent(msgEvent mi.MetricEvent) error {
	if msg, err := json.Marshal(msgEvent); err != nil {
		logger.KafkaLog.Errorw("Publishing nf status marshal failed", "error", err)
		return err
	} else {
		logger.KafkaLog.Debugw("Publishing nf status event", "message", string(msg))
		if err := StatWriter.SendMessage(msg); err != nil {
			logger.KafkaLog.Errorw("Publishing nf status event failed", "error", err)
		}
	}
	return nil
}
