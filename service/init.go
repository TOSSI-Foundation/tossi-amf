// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package service

import (
	ctxt "context"
	"fmt"
	"net/http"
	_ "net/http/pprof" // Using package only for invoking initialization.
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	nasLogger "github.com/TOSSI-Foundation/Tossi-libs/nas/logger"
	ngapLogger "github.com/TOSSI-Foundation/Tossi-libs/ngap/logger"
	openapiLogger "github.com/TOSSI-Foundation/Tossi-libs/openapi/logger"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/nfConfigApi"
	nrfCache "github.com/TOSSI-Foundation/Tossi-libs/openapi/nrfcache"
	"github.com/TOSSI-Foundation/Tossi-libs/util/http2_util"
	utilLogger "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/gin-contrib/cors"
	"github.com/TOSSI-Foundation/tossi-amf/communication"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	amfContext "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/eventexposure"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	"github.com/TOSSI-Foundation/tossi-amf/httpcallback"
	"github.com/TOSSI-Foundation/tossi-amf/location"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
	"github.com/TOSSI-Foundation/tossi-amf/mt"
	"github.com/TOSSI-Foundation/tossi-amf/nfregistration"
	"github.com/TOSSI-Foundation/tossi-amf/ngap"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	ngap_service "github.com/TOSSI-Foundation/tossi-amf/ngap/service"
	"github.com/TOSSI-Foundation/tossi-amf/oam"
	"github.com/TOSSI-Foundation/tossi-amf/polling"
	"github.com/TOSSI-Foundation/tossi-amf/producer"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
	"github.com/TOSSI-Foundation/tossi-amf/tracing"
	"github.com/TOSSI-Foundation/tossi-amf/util"
	"github.com/urfave/cli/v3"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

type AMF struct{}

const IMSI_PREFIX = "imsi-"

type (
	// Config information.
	Config struct {
		cfg string
	}
)

var config Config

var amfCLi = []cli.Flag{
	&cli.StringFlag{
		Name:     "cfg",
		Usage:    "amf config file",
		Required: true,
	},
}

func (*AMF) GetCliCmd() (flags []cli.Flag) {
	return amfCLi
}

func (amf *AMF) Initialize(ctx ctxt.Context, c *cli.Command) error {
	config = Config{
		cfg: c.String("cfg"),
	}

	absPath, err := filepath.Abs(config.cfg)
	if err != nil {
		logger.CfgLog.Errorw("Initialize failed", "error", err)
		return err
	}

	if err := factory.InitConfigFactory(absPath); err != nil {
		return err
	}

	amf.setLogLevel()

	// Initiating a server for profiling
	if factory.AmfConfig.Configuration.DebugProfilePort != 0 {
		addr := fmt.Sprintf(":%d", factory.AmfConfig.Configuration.DebugProfilePort)
		go func() {
			if err := http.ListenAndServe(addr, nil); err != nil {
				logger.InitLog.Errorw("Initialize failed", "error", err)
			}
		}()
	}

	if err := factory.CheckConfigVersion(); err != nil {
		return err
	}

	factory.AmfConfig.CfgLocation = absPath

	return nil
}

func (amf *AMF) setLogLevel() {
	cfgLogger := factory.AmfConfig.Logger
	if cfgLogger == nil {
		logger.InitLog.Warnw("No log level in the configuration: using the default")
		return
	}

	utilLogger.ApplyLogSetting("AMF", cfgLogger.AMF, logger.InitLog, logger.SetLogLevel)
	utilLogger.ApplyLogSetting("NAS", cfgLogger.NAS, nasLogger.NasLog, nasLogger.SetLogLevel)
	utilLogger.ApplyLogSetting("NGAP", cfgLogger.NGAP, ngapLogger.NgapLog, ngapLogger.SetLogLevel)
	utilLogger.ApplyLogSetting("OpenApi", cfgLogger.OpenApi, openapiLogger.OpenapiLog, openapiLogger.SetLogLevel)
	utilLogger.ApplyLogSetting("Util", cfgLogger.Util, utilLogger.UtilLog, utilLogger.SetLogLevel)
}

func (amf *AMF) Start() {
	logger.InitLog.Infow("Starting the NF services")
	var err error

	router := utilLogger.NewGinWithZap(logger.GinLog)
	router.Use(cors.New(cors.Config{
		AllowMethods: []string{"GET", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"},
		AllowHeaders: []string{
			"Origin", "Content-Length", "Content-Type", "User-Agent", "Referrer", "Host",
			"Token", "X-Requested-With",
		},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		AllowAllOrigins:  true,
		MaxAge:           86400,
	}))

	httpcallback.AddService(router)
	oam.AddService(router)
	for _, serviceName := range factory.AmfConfig.Configuration.ServiceNameList {
		switch models.ServiceName(serviceName) {
		case models.SERVICENAME_NAMF_COMM:
			communication.AddService(router)
		case models.SERVICENAME_NAMF_EVTS:
			eventexposure.AddService(router)
			producer.EnableEventNotify()
		case models.SERVICENAME_NAMF_MT:
			mt.AddService(router)
		case models.SERVICENAME_NAMF_LOC:
			location.AddService(router)
		}
	}

	metrics.RegisterHealth(ngap_service.Healthy)

	go metrics.InitMetrics()

	if err = metrics.InitialiseKafkaStream(factory.AmfConfig.Configuration); err != nil {
		logger.InitLog.Errorw("Initialise kafka stream failed", "error", err)
	}

	self := amfContext.AMF_Self()
	util.InitAmfContext(self)
	if self.EnableDbStore {
		self.Drsm, err = util.InitDrsm()
		if err != nil {
			logger.InitLog.Errorw("Initialise DRSM failed", "error", err)
		}

		// Here, synchronously, rather than in a goroutine after the NGAP
		// listener is up. Serving before the datastore is ready means a UE
		// whose lookup misses the in-memory pool is answered as unknown, and a
		// stored context can be duplicated or its release lost -- and since a
		// setup failure ends the AMF, accepting UEs first only accepts them
		// into a process about to exit. InitDrsm above already blocks on
		// reaching MongoDB for the same reason, so this is where that wait
		// already happens.
		//
		// Fatalf, and here it is the whole of the cleanup there is to do: this
		// runs before the NRF registration below, before the NGAP listener and
		// before the SBI server, so there is no association to drain and no
		// registration to withdraw. The graceful path exists for a failure
		// after the AMF has started serving; this one cannot be.
		if setupErr := amfContext.SetupAmfCollection(); setupErr != nil {
			logger.InitLog.Fatalw("Could not set up the AMF collection", "error", setupErr)
		}
	}
	ctx, cancelServices := ctxt.WithCancel(ctxt.Background())

	if factory.AmfConfig.Configuration.Telemetry != nil && factory.AmfConfig.Configuration.Telemetry.Enabled {
		var tp *sdktrace.TracerProvider
		tp, err = tracing.InitTracer(ctx, tracing.TelemetryConfig{
			OTLPEndpoint:   factory.AmfConfig.Configuration.Telemetry.OtlpEndpoint,
			ServiceName:    "amf",
			ServiceVersion: factory.AmfConfig.Info.Version,
			Ratio:          *factory.AmfConfig.Configuration.Telemetry.Ratio,
		})
		if err != nil {
			logger.InitLog.Fatalw("Could not initialize tracer", "error", err)
		}
		logger.InitLog.Infow("Tracer initialized successfully")
		defer func() {
			err = tp.Shutdown(ctx)
			if err != nil {
				logger.InitLog.Errorw("Failed to shutdown tracer", "error", err)
			} else {
				logger.InitLog.Infow("Tracer shutdown successfully")
			}
		}()
	}

	registrationChan := make(chan []nfConfigApi.AccessAndMobility, 100)
	contextUpdateChan := make(chan []nfConfigApi.AccessAndMobility, 100)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		polling.StartPollingService(ctx, factory.AmfConfig.Configuration.WebuiUri, registrationChan, contextUpdateChan)
	}()
	if factory.AmfConfig.Configuration.EnableNfLoadReport {
		cpus := nfregistration.EnableLoadReport(factory.AmfConfig.Configuration.NfLoadCpus)
		logger.InitLog.Infow("NF load is reported in the NRF heartbeat, as a percentage of the CPUs", "cpus", cpus)
	}
	go func() {
		defer wg.Done()
		nfregistration.StartNfRegistrationService(ctx, registrationChan)
	}()

	// Update AMF context using polled config
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case cfg := <-contextUpdateChan:
				err = amfContext.UpdateAmfContext(self, cfg)
				if err != nil {
					logger.PollConfigLog.Errorw("AMF context update failed", "error", err)
				} else {
					logger.PollConfigLog.Debugw("AMF context updated from the NMS configuration")
				}
			}
		}
	}()

	addr := fmt.Sprintf("%s:%d", self.BindingIPv4, self.SBIPort)

	ngapHandler := ngap_service.NGAPHandler{
		HandleMessage:      ngap.Dispatch,
		HandleNotification: ngap.HandleSCTPNotification,
	}
	ngap_service.Run(self.NgapIpList, self.NgapPort, ngapHandler)

	if self.EnableNrfCaching {
		logger.InitLog.Infow("NRF discovery cache on")
		nrfCache.InitNrfCaching(self.NrfCacheEvictionInterval*time.Second, consumer.SendNfDiscoveryToNrfCacheQuery)
	}

	if self.EnableSctpLb {
		go StartGrpcServer(ctx, self.SctpGrpcPort)
	}

	var tracerProvider *sdktrace.TracerProvider

	signalChannel := make(chan os.Signal, 1)
	signal.Notify(signalChannel, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signalChannel
		amf.Terminate(cancelServices, &wg, tracerProvider)
		os.Exit(0)
	}()

	sslLog := filepath.Dir(factory.AmfConfig.CfgLocation) + "/sslkey.log"
	server, err := http2_util.NewServer(addr, sslLog, router)

	if server == nil {
		logger.InitLog.Errorw("Initialize HTTP server failed", "error", err)
		return
	}

	if err != nil {
		logger.InitLog.Warnw("SBI server could not be set up", "error", err)
	}

	serverScheme := factory.AmfConfig.Configuration.Sbi.Scheme
	switch serverScheme {
	case "http":
		err = server.ListenAndServe()
	case "https":
		err = server.ListenAndServeTLS(self.PEM, self.Key)
	default:
		logger.InitLog.Fatalw("HTTP server setup failed: invalid server scheme", "server_scheme", utilLogger.Text(serverScheme))
		return
	}

	if err != nil {
		logger.InitLog.Fatalw("HTTP server setup failed", "error", err)
	}
}

// Used in AMF planned removal procedure
func (amf *AMF) Terminate(cancelServices ctxt.CancelFunc, wg *sync.WaitGroup, tracerProvider *sdktrace.TracerProvider) {
	logger.InitLog.Infow("TossiCore AMF stopping")
	amfSelf := amfContext.AMF_Self()

	ctx := ctxt.Background()
	cancelServices()
	// TODO: forward registered UE contexts to target AMF in the same AMF set if there is one

	// deregister with NRF
	nfregistration.DeregisterNF(ctx)

	// send AMF status indication to ran to notify ran that this AMF will be unavailable
	logger.InitLog.Infow("Send AMF Status Indication to Notify RANs due to AMF terminating")
	unavailableGuamiList := ngap_message.BuildUnavailableGUAMIList(amfSelf.ServedGuamiList)
	amfSelf.AmfRanPool.Range(func(key, value any) bool {
		ran := value.(*amfContext.AmfRan)
		ngap_message.SendAMFStatusIndication(ran, unavailableGuamiList)
		return true
	})

	ngap_service.Stop()

	callback.SendAmfStatusChangeNotify(models.STATUSCHANGE_AMF_UNAVAILABLE, amfSelf.ServedGuamiList)

	amfSelf.NfStatusSubscriptions.Range(func(nfInstanceId, v any) bool {
		if subscriptionId, ok := amfSelf.NfStatusSubscriptions.Load(nfInstanceId); ok {
			logger.InitLog.Debugw("SubscriptionId is", "string", utilLogger.Lazy(subscriptionId.(string)))
			problemDetails, err := consumer.SendRemoveSubscription(ctx, subscriptionId.(string))
			if problemDetails != nil {
				logger.InitLog.Errorw("Remove NF Subscription Failed Problem", "problem_details", utilLogger.Text(problemDetails))
			} else if err != nil {
				logger.InitLog.Errorw("Remove NF Subscription failed", "error", err)
			} else {
				logger.InitLog.Infow("NF status subscription removed at the NRF")
			}
		}
		return true
	})
	if tracerProvider != nil {
		err := tracerProvider.Shutdown(ctx)
		if err != nil {
			logger.InitLog.Errorw("Failed to shutdown tracer", "error", err)
		} else {
			logger.InitLog.Infow("Tracer shutdown successfully")
		}
	}
	wg.Wait()
	logger.InitLog.Infow("TossiCore AMF stopped")
}
