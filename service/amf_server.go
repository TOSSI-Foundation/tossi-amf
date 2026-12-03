// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package service

import (
	"context"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net"
	"os"

	mi "github.com/TOSSI-Foundation/Tossi-libs/util/metricinfo"
	amfContext "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
	"github.com/TOSSI-Foundation/tossi-amf/ngap"
	"github.com/TOSSI-Foundation/tossi-amf/protos/tossiAmfServer"
	"google.golang.org/grpc"
)

type Server struct {
	tossiAmfServer.UnimplementedNgapServiceServer
}

func (s *Server) HandleMessage(srv tossiAmfServer.NgapService_HandleMessageServer) error {
	ctx := srv.Context()
	Amf2RanMsgChan := make(chan *tossiAmfServer.AmfMessage, 100)

	go func() {
		for {
			msg1 := <-Amf2RanMsgChan
			logger.GrpcLog.Infow("Send Response message body from client: Verbose - GnbId", "amf_id", msg1.AmfId, "verbose_msg", msg1.VerboseMsg, "msg_type", tossilog.Text(msg1.Msgtype), "gnb_id", tossilog.Text(msg1.GnbId))
			if err := srv.Send(msg1); err != nil {
				logger.GrpcLog.Errorw("Error in sending response")
			}
		}
	}()

	for {
		req, err := srv.Recv() /* TODO : handle errors */
		if err != nil {
			logger.GrpcLog.Errorw("Error in SCTPLB stream", "error", err)
			break
		} else {
			logger.GrpcLog.Debugw("Receive message body from client, Verbose", "sctplb_id", req.SctplbId, "gnb_ip", tossilog.Lazy(req.GnbIpAddr), "gnb_id", tossilog.Lazy(req.GnbId), "verbose_msg", req.VerboseMsg, "msg_type", tossilog.Lazy(req.Msgtype))
			switch req.Msgtype {
			case tossiAmfServer.MsgType_INIT_MSG:
				rsp := &tossiAmfServer.AmfMessage{}
				rsp.VerboseMsg = "Hello From AMF Pod !"
				rsp.Msgtype = tossiAmfServer.MsgType_INIT_MSG
				rsp.AmfId = os.Getenv("HOSTNAME")
				logger.GrpcLog.Debugw("Send Response message body from client: Verbose", "amf_id", rsp.AmfId, "verbose_msg", rsp.VerboseMsg, "msg_type", tossilog.Lazy(rsp.Msgtype))
				amfSelf := amfContext.AMF_Self()
				var ran *amfContext.AmfRan
				var ok bool
				if ran, ok = amfSelf.AmfRanFindByGnbId(req.GnbId); !ok {
					ran = amfSelf.NewAmfRanId(req.GnbId)
					if req.GnbId != "" {
						ran.GnbId = req.GnbId
						ran.RanId = ran.ConvertGnbIdToRanId(ran.GnbId)
						logger.GrpcLog.Debugw("RanID", "ran_id", tossilog.Lazy(ran.RanID()), "gnb_id", tossilog.Lazy(req.GnbId))
						rsp.GnbId = req.GnbId

						// send nf(gnb) status notification
						gnbStatus := mi.MetricEvent{
							EventType: mi.CNfStatusEvt,
							NfStatusData: mi.CNfStatus{
								NfType:   mi.NfTypeGnb,
								NfStatus: mi.NfStatusConnected, NfName: req.GnbId,
							},
						}

						if *factory.AmfConfig.Configuration.KafkaInfo.EnableKafka {
							if err := metrics.StatWriter.PublishNfStatusEvent(gnbStatus); err != nil {
								logger.GrpcLog.Errorw("Error publishing NfStatusEvent", "nf_status_event", err)
							}
						}
					}
				}
				ran.Amf2RanMsgChan = Amf2RanMsgChan
				if err := srv.Send(rsp); err != nil {
					logger.GrpcLog.Errorw("Error in sending response")
				}
			case tossiAmfServer.MsgType_GNB_DISC:
				logger.GrpcLog.Infow("GNB disconnected")
				ngap.HandleSCTPNotificationLb(req.GnbId)
				// send nf(gnb) status notification
				gnbStatus := mi.MetricEvent{
					EventType: mi.CNfStatusEvt,
					NfStatusData: mi.CNfStatus{
						NfType:   mi.NfTypeGnb,
						NfStatus: mi.NfStatusDisconnected, NfName: req.GnbId,
					},
				}
				if *factory.AmfConfig.Configuration.KafkaInfo.EnableKafka {
					if err := metrics.StatWriter.PublishNfStatusEvent(gnbStatus); err != nil {
						logger.GrpcLog.Errorw("Error publishing NfStatusEvent", "nf_status_event", err)
					}
				}
			case tossiAmfServer.MsgType_GNB_CONN:
				logger.GrpcLog.Infow("New gNB Connected")
				// send nf(gnb) status notification
				gnbStatus := mi.MetricEvent{
					EventType: mi.CNfStatusEvt,
					NfStatusData: mi.CNfStatus{
						NfType:   mi.NfTypeGnb,
						NfStatus: mi.NfStatusConnected, NfName: req.GnbId,
					},
				}
				if *factory.AmfConfig.Configuration.KafkaInfo.EnableKafka {
					if err := metrics.StatWriter.PublishNfStatusEvent(gnbStatus); err != nil {
						logger.GrpcLog.Errorw("Error publishing NfStatusEvent", "nf_status_event", err)
					}
				}
			default:
				ngap.DispatchLb(ctx, req, Amf2RanMsgChan)
			}
		}
	}
	return nil
}

func StartGrpcServer(ctx context.Context, port int) {
	endpt := fmt.Sprintf(":%d", port)
	logger.GrpcLog.Infow("AMF gRPC server is starting on port", "endpt", endpt)
	lisCfg := net.ListenConfig{}
	lis, err := lisCfg.Listen(ctx, "tcp", endpt)
	if err != nil {
		logger.GrpcLog.Errorw("Failed to listen", "error", err)
	}

	s := Server{}

	grpcServer := grpc.NewServer()

	tossiAmfServer.RegisterNgapServiceServer(grpcServer, &s)

	if err := grpcServer.Serve(lis); err != nil {
		logger.GrpcLog.Errorw("Failed to serve", "error", err)
	}
}
