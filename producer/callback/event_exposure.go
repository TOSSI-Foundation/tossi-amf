// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package callback

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

// maxProblemBody bounds how much of an error response is read for its cause.
const maxProblemBody = 64 << 10

// SendAmfEventNotification POSTs an AmfEventNotification to a subscription's eventNotifyUri
// (TS 29.518 §5.3.2.4.1, §6.2.5.2). It returns the consumer's status code and, for an error
// response carrying ProblemDetails, its cause. 307/308 are followed by the HTTP client.
func SendAmfEventNotification(ctx context.Context, notifyURI string, notification models.AmfEventNotification) (
	status int, cause string, err error,
) {
	httpResponse, err := postCallbackJSON(ctx, notifyURI, notification)
	if err != nil {
		closeCallbackResponseBody(httpResponse)
		return 0, "", err
	}
	defer closeCallbackResponseBody(httpResponse)

	if httpResponse.StatusCode >= http.StatusBadRequest {
		var problem models.ProblemDetails
		body, readErr := io.ReadAll(io.LimitReader(httpResponse.Body, maxProblemBody))
		if readErr == nil && json.Unmarshal(body, &problem) == nil {
			cause = problem.GetCause()
		}
	}
	return httpResponse.StatusCode, cause, nil
}
