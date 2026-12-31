package core

import (
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func RedactText(rt *Runtime, value string) string {
	if value == "" {
		return value
	}
	var explicit []string
	if rt != nil && rt.Secrets != nil {
		explicit = rt.Secrets.RedactionValues()
	}
	return sign.Redact(value, explicit)
}

func RedactVerification(rt *Runtime, verification s3store.Verification) s3store.Verification {
	for index := range verification.Errors {
		verification.Errors[index] = RedactText(rt, verification.Errors[index])
	}
	for index := range verification.Checks {
		verification.Checks[index].Detail = RedactText(rt, verification.Checks[index].Detail)
	}
	return verification
}

func RedactRunRecord(rt *Runtime, record s3store.RunRecord) s3store.RunRecord {
	record.Error = RedactText(rt, record.Error)
	record.Reason = RedactText(rt, record.Reason)
	record.ResticCheck.Error = RedactText(rt, record.ResticCheck.Error)
	record.Verification = RedactVerification(rt, record.Verification)
	return record
}

func RedactQuiesceState(rt *Runtime, state *s3store.QuiesceState) {
	if state == nil {
		return
	}
	state.Error = RedactText(rt, state.Error)
}

func RedactPruneState(rt *Runtime, state *s3store.PruneState) {
	if state == nil {
		return
	}
	state.Error = RedactText(rt, state.Error)
}

func RedactDrillAttempt(rt *Runtime, attempt s3store.DrillAttempt) s3store.DrillAttempt {
	attempt.Error = RedactText(rt, attempt.Error)
	attempt.Verification = RedactVerification(rt, attempt.Verification)
	return attempt
}

func RedactDrillMarker(rt *Runtime, marker *s3store.DrillMarker) {
	if marker == nil {
		return
	}
	marker.Error = RedactText(rt, marker.Error)
	marker.Verification = RedactVerification(rt, marker.Verification)
	marker.LastAttempt = RedactDrillAttempt(rt, marker.LastAttempt)
	if marker.LastSuccess != nil {
		lastSuccess := RedactDrillAttempt(rt, *marker.LastSuccess)
		marker.LastSuccess = &lastSuccess
	}
}

func RedactRestorePayload(rt *Runtime, payload *s3store.RestorePayload) {
	if payload == nil {
		return
	}
	payload.Error = RedactText(rt, payload.Error)
	payload.Verification = RedactVerification(rt, payload.Verification)
	for index := range payload.Checks {
		payload.Checks[index].Detail = RedactText(rt, payload.Checks[index].Detail)
	}
	for index := range payload.Warnings {
		payload.Warnings[index] = RedactText(rt, payload.Warnings[index])
	}
}
