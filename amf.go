// SPDX-FileCopyrightText: 2024 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package main

import (
	"context"
	"fmt"
	"os"

	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	amfContext "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/service"
	"github.com/urfave/cli/v3"
)

var AMF = &service.AMF{}

func main() {
	app := &cli.Command{}
	app.Name = "amf"
	tossilog.LogStart(logger.AppLog, "AMF")
	app.Usage = "Access & Mobility Management function"
	app.UsageText = "amf -cfg <amf_config_file.conf>"
	app.Action = action
	app.Flags = AMF.GetCliCmd()
	if err := app.Run(context.Background(), os.Args); err != nil {
		logger.AppLog.Fatalw("AMF run failed", "error", err)
	}
}

func action(ctx context.Context, c *cli.Command) error {
	if err := AMF.Initialize(ctx, c); err != nil {
		logger.CfgLog.Errorw("Action failed", "error", err)
		return fmt.Errorf("failed to initialize")
	}

	tossilog.StartStatus(logger.AppLog, "AMF", amfContext.AMF_Self().StatusNumbers)
	AMF.Start()

	return nil
}
