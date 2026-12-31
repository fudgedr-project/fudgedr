package s3gw

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/fudgedr-project/fudgedr/internal/sign"
)

func (g *Gateway) handleS3(w http.ResponseWriter, r *http.Request) {
	verified, err := g.verifySigV4Header(r)
	if err != nil {
		writeError(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
		return
	}
	body, status, err := g.spoolRequest(r)
	if err != nil {
		code := "InvalidRequest"
		if status == http.StatusRequestEntityTooLarge {
			code = "EntityTooLarge"
		}
		writeError(w, status, code, err.Error())
		return
	}
	defer body.Close()
	if err := verified.verifyBody(body); err != nil {
		writeError(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
		return
	}
	credential := verified.credential
	urlPath := strings.TrimPrefix(r.URL.Path, "/")
	if urlPath == "" {
		g.handleService(w, r, credential)
		return
	}
	parts := strings.SplitN(urlPath, "/", 2)
	bucket := parts[0]
	if bucket != g.cfg.LogicalBucket {
		writeError(w, http.StatusNotFound, "NoSuchBucket", "bucket does not exist")
		return
	}
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	key, err = normalizeKey(key)
	if err != nil {
		writeError(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	decodedBody, decodeErr := decodePayloadSpool(body, r.Header.Get("X-Amz-Content-Sha256"), r.Header.Get("Content-Encoding"))
	if decodeErr != nil {
		writeError(w, http.StatusBadRequest, "InvalidRequest", decodeErr.Error())
		return
	}
	if decodedBody != body {
		defer decodedBody.Close()
	}
	g.routeS3(w, r, credential, key, r.URL.Query(), decodedBody)
}

func (g *Gateway) routeS3(w http.ResponseWriter, r *http.Request, credential Credential, key string, query url.Values, body *bodySpool) {
	switch {
	case key == "" && r.Method == http.MethodHead:
		if !hasReadRule(credential) {
			writeError(w, http.StatusForbidden, "AccessDenied", "read not allowed")
			return
		}
		g.handleHeadBucket(w, r)
	case key == "" && r.Method == http.MethodGet && query.Has("location"):
		if !hasReadRule(credential) {
			writeError(w, http.StatusForbidden, "AccessDenied", "read not allowed")
			return
		}
		g.handleLocation(w)
	case key == "" && r.Method == http.MethodGet:
		prefix, err := normalizeKey(query.Get("prefix"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "InvalidRequest", err.Error())
			return
		}
		if !hasListRule(credential) || !listPrefixAllowed(credential, prefix) {
			writeError(w, http.StatusForbidden, "AccessDenied", "read not allowed for prefix")
			return
		}
		g.handleList(w, r, credential, query, prefix)
	case key != "" && query.Has("uploads") && r.Method == http.MethodPost:
		if !checkWrite(credential, key) {
			writeError(w, http.StatusForbidden, "AccessDenied", "write not allowed for key")
			return
		}
		g.handleCreateMultipart(w, r, key)
	case key != "" && query.Has("uploadId"):
		if !checkWrite(credential, key) {
			writeError(w, http.StatusForbidden, "AccessDenied", "write not allowed for key")
			return
		}
		g.handleMultipart(w, r, key, query, body)
	case key == "" && query.Has("delete") && r.Method == http.MethodPost:
		g.handleMultiDelete(w, r, credential, body)
	case key != "":
		g.handleObject(w, r, credential, key, body)
	default:
		writeError(w, http.StatusNotImplemented, "NotImplemented", "unsupported request")
	}
}

func (g *Gateway) handleService(w http.ResponseWriter, r *http.Request, credential Credential) {
	if r.Method == http.MethodGet {
		if !hasReadRule(credential) {
			writeError(w, http.StatusForbidden, "AccessDenied", "read not allowed")
			return
		}
		type bucketEntry struct {
			Name         string `xml:"Name"`
			CreationDate string `xml:"CreationDate"`
		}
		response := struct {
			XMLName xml.Name      `xml:"ListAllMyBucketsResult"`
			Xmlns   string        `xml:"xmlns,attr"`
			Buckets []bucketEntry `xml:"Buckets>Bucket"`
		}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Buckets: []bucketEntry{{Name: g.cfg.LogicalBucket, CreationDate: time.Now().UTC().Format(time.RFC3339)}}}
		writeXML(w, http.StatusOK, response)
		return
	}
	writeError(w, http.StatusNotImplemented, "NotImplemented", "unsupported service request")
}

func (g *Gateway) handleHeadBucket(w http.ResponseWriter, r *http.Request) {
	if _, err := g.client.HeadBucket(r.Context(), &s3.HeadBucketInput{Bucket: aws.String(g.cfg.UpstreamBucket)}); err != nil {
		writeError(w, http.StatusNotFound, "NoSuchBucket", "upstream bucket unavailable")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) handleLocation(w http.ResponseWriter) {
	response := struct {
		XMLName xml.Name `xml:"LocationConstraint"`
		Xmlns   string   `xml:"xmlns,attr"`
		Value   string   `xml:",chardata"`
	}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Value: g.cfg.UpstreamRegion}
	writeXML(w, http.StatusOK, response)
}

func listPrefixAllowed(credential Credential, prefix string) bool {
	return checkList(credential, prefix) || checkList(credential, strings.TrimSuffix(prefix, "/")+"/")
}

func (g *Gateway) handleList(w http.ResponseWriter, r *http.Request, credential Credential, query url.Values, prefix string) {
	delimiter := query.Get("delimiter")
	continuation := query.Get("continuation-token")
	maxKeys := int32(1000)
	if raw := query.Get("max-keys"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			if parsed > 1000 {
				parsed = 1000
			}
			maxKeys = int32(parsed)
		}
	}
	input := &s3.ListObjectsV2Input{
		Bucket:  aws.String(g.cfg.UpstreamBucket),
		Prefix:  aws.String(g.upstreamKey(prefix)),
		MaxKeys: aws.Int32(maxKeys),
	}
	if delimiter != "" {
		input.Delimiter = aws.String(delimiter)
	}
	if continuation != "" {
		input.ContinuationToken = aws.String(continuation)
	}
	output, err := g.client.ListObjectsV2(r.Context(), input)
	if err != nil {
		writeS3Error(w, err)
		return
	}
	type content struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
		StorageClass string `xml:"StorageClass"`
	}
	type commonPrefix struct {
		Prefix string `xml:"Prefix"`
	}
	response := struct {
		XMLName               xml.Name       `xml:"ListBucketResult"`
		Xmlns                 string         `xml:"xmlns,attr"`
		Name                  string         `xml:"Name"`
		Prefix                string         `xml:"Prefix"`
		KeyCount              int            `xml:"KeyCount"`
		MaxKeys               int32          `xml:"MaxKeys"`
		IsTruncated           bool           `xml:"IsTruncated"`
		NextContinuationToken string         `xml:"NextContinuationToken,omitempty"`
		Delimiter             string         `xml:"Delimiter,omitempty"`
		Contents              []content      `xml:"Contents"`
		CommonPrefixes        []commonPrefix `xml:"CommonPrefixes"`
	}{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Name: g.cfg.LogicalBucket, Prefix: prefix,
		MaxKeys: maxKeys, IsTruncated: aws.ToBool(output.IsTruncated),
		Delimiter: delimiter,
	}
	if output.NextContinuationToken != nil {
		response.NextContinuationToken = aws.ToString(output.NextContinuationToken)
	}
	for _, object := range output.Contents {
		logical := g.logicalKey(aws.ToString(object.Key))
		if !checkRead(credential, logical) {
			continue
		}
		response.Contents = append(response.Contents, content{
			Key:          logical,
			LastModified: aws.ToTime(object.LastModified).UTC().Format(time.RFC3339),
			ETag:         aws.ToString(object.ETag), Size: aws.ToInt64(object.Size), StorageClass: "STANDARD",
		})
	}
	for _, common := range output.CommonPrefixes {
		logical := g.logicalKey(aws.ToString(common.Prefix))
		if !checkRead(credential, logical) {
			continue
		}
		response.CommonPrefixes = append(response.CommonPrefixes, commonPrefix{Prefix: logical})
	}
	response.KeyCount = len(response.Contents)
	writeXML(w, http.StatusOK, response)
}

func (g *Gateway) handleObject(w http.ResponseWriter, r *http.Request, credential Credential, key string, body *bodySpool) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		g.handleGetObject(w, r, credential, key)
	case http.MethodPut:
		g.handlePutObject(w, r, credential, key, body)
	case http.MethodDelete:
		g.handleDeleteObject(w, r, credential, key)
	default:
		writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported method")
	}
}

func (g *Gateway) handleGetObject(w http.ResponseWriter, r *http.Request, credential Credential, key string) {
	if !checkRead(credential, key) {
		writeError(w, http.StatusForbidden, "AccessDenied", "read not allowed for key")
		return
	}
	if r.Method == http.MethodHead {
		g.headObject(w, r, credential, key)
		return
	}
	g.getObject(w, r, credential, key)
}

func (g *Gateway) headObject(w http.ResponseWriter, r *http.Request, credential Credential, key string) {
	head, err := g.client.HeadObject(r.Context(), &s3.HeadObjectInput{
		Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		IfMatch: headerPtr(r, "If-Match"), IfNoneMatch: headerPtr(r, "If-None-Match"),
	})
	if err != nil {
		writeGetObjectError(w, err, credential, key)
		return
	}
	setObjectHeaders(w, head.ETag, head.ContentLength, head.LastModified, head.ContentRange, head.AcceptRanges)
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) getObject(w http.ResponseWriter, r *http.Request, credential Credential, key string) {
	input := &s3.GetObjectInput{
		Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		IfMatch: headerPtr(r, "If-Match"), IfNoneMatch: headerPtr(r, "If-None-Match"),
	}
	if rangeHeader := r.Header.Get("Range"); rangeHeader != "" {
		input.Range = aws.String(rangeHeader)
	}
	output, err := g.client.GetObject(r.Context(), input)
	if err != nil {
		writeGetObjectError(w, err, credential, key)
		return
	}
	defer output.Body.Close()
	setObjectHeaders(w, output.ETag, output.ContentLength, output.LastModified, output.ContentRange, output.AcceptRanges)
	w.Header().Set("Content-Type", aws.ToString(output.ContentType))
	if output.ContentRange != nil {
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_, _ = io.Copy(w, output.Body)
}

func (g *Gateway) handlePutObject(w http.ResponseWriter, r *http.Request, credential Credential, key string, body *bodySpool) {
	if !checkWrite(credential, key) {
		writeError(w, http.StatusForbidden, "AccessDenied", "write not allowed for key")
		return
	}
	reader, err := body.ReadSeeker()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	defer reader.Close()
	input := &s3.PutObjectInput{
		Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		Body: reader, IfMatch: headerPtr(r, "If-Match"), IfNoneMatch: headerPtr(r, "If-None-Match"),
	}
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	conditional := input.IfMatch != nil || input.IfNoneMatch != nil
	output, err := g.writeClient(conditional).PutObject(r.Context(), input)
	if err != nil {
		writeS3Error(w, err)
		return
	}
	w.Header().Set("ETag", aws.ToString(output.ETag))
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) handleDeleteObject(w http.ResponseWriter, r *http.Request, credential Credential, key string) {
	if !checkDelete(credential, key) {
		writeError(w, http.StatusForbidden, "AccessDenied", "delete not allowed for key")
		return
	}
	ifMatch := headerPtr(r, "If-Match")
	_, err := g.writeClient(ifMatch != nil).DeleteObject(r.Context(), &s3.DeleteObjectInput{
		Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		IfMatch: ifMatch,
	})
	if err != nil {
		writeS3Error(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gateway) handleCreateMultipart(w http.ResponseWriter, r *http.Request, key string) {
	if rejectConditionalHeaders(w, r, "multipart create") {
		return
	}
	output, err := g.writeClient(true).CreateMultipartUpload(r.Context(), &s3.CreateMultipartUploadInput{
		Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		ContentType: headerPtr(r, "Content-Type"),
	})
	if err != nil {
		writeS3Error(w, err)
		return
	}
	response := struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		Xmlns    string   `xml:"xmlns,attr"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		UploadID string   `xml:"UploadId"`
	}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Bucket: g.cfg.LogicalBucket, Key: key, UploadID: aws.ToString(output.UploadId)}
	writeXML(w, http.StatusOK, response)
}

func (g *Gateway) handleMultipart(w http.ResponseWriter, r *http.Request, key string, query url.Values, body *bodySpool) {
	if rejectConditionalHeaders(w, r, "multipart upload") {
		return
	}
	client := g.writeClient(true)
	uploadID := query.Get("uploadId")
	switch r.Method {
	case http.MethodPut:
		partNumber, err := strconv.Atoi(query.Get("partNumber"))
		if err != nil {
			writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid partNumber")
			return
		}
		reader, err := body.ReadSeeker()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		defer reader.Close()
		output, err := client.UploadPart(r.Context(), &s3.UploadPartInput{
			Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
			UploadId: aws.String(uploadID), PartNumber: aws.Int32(int32(partNumber)), Body: reader,
		})
		if err != nil {
			writeS3Error(w, err)
			return
		}
		w.Header().Set("ETag", aws.ToString(output.ETag))
		w.WriteHeader(http.StatusOK)
	case http.MethodPost:
		data, readErr := body.Bytes()
		if readErr != nil {
			writeError(w, http.StatusInternalServerError, "InternalError", readErr.Error())
			return
		}
		var complete struct {
			Parts []struct {
				PartNumber int32  `xml:"PartNumber"`
				ETag       string `xml:"ETag"`
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(data, &complete); err != nil {
			writeError(w, http.StatusBadRequest, "MalformedXML", err.Error())
			return
		}
		parts := make([]types.CompletedPart, 0, len(complete.Parts))
		for _, part := range complete.Parts {
			parts = append(parts, types.CompletedPart{PartNumber: aws.Int32(part.PartNumber), ETag: aws.String(part.ETag)})
		}
		output, err := client.CompleteMultipartUpload(r.Context(), &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
			UploadId: aws.String(uploadID), MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
		})
		if err != nil {
			writeS3Error(w, err)
			return
		}
		response := struct {
			XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
			Xmlns   string   `xml:"xmlns,attr"`
			Bucket  string   `xml:"Bucket"`
			Key     string   `xml:"Key"`
			ETag    string   `xml:"ETag"`
		}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", Bucket: g.cfg.LogicalBucket, Key: key, ETag: aws.ToString(output.ETag)}
		writeXML(w, http.StatusOK, response)
	case http.MethodDelete:
		if _, err := client.AbortMultipartUpload(r.Context(), &s3.AbortMultipartUploadInput{
			Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)), UploadId: aws.String(uploadID),
		}); err != nil {
			writeS3Error(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported multipart method")
	}
}

const (
	maxMultiDeleteObjects = 1000
	maxMultiDeleteBytes   = 2 << 20
)

func (g *Gateway) handleMultiDelete(w http.ResponseWriter, r *http.Request, credential Credential, body *bodySpool) {
	if rejectConditionalHeaders(w, r, "multi-delete") {
		return
	}
	if body.size > maxMultiDeleteBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "EntityTooLarge", "multi-delete request body exceeds maximum allowed size")
		return
	}
	data, err := body.Bytes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	var request struct {
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
		Quiet bool `xml:"Quiet"`
	}
	if err := xml.Unmarshal(data, &request); err != nil {
		writeError(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	if len(request.Objects) > maxMultiDeleteObjects {
		writeError(w, http.StatusBadRequest, "MalformedXML", "multi-delete request contains more than 1000 objects")
		return
	}
	type deletedEntry struct {
		Key string `xml:"Key"`
	}
	type errorEntry struct {
		Key     string `xml:"Key"`
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	response := struct {
		XMLName xml.Name       `xml:"DeleteResult"`
		Xmlns   string         `xml:"xmlns,attr"`
		Deleted []deletedEntry `xml:"Deleted"`
		Errors  []errorEntry   `xml:"Error"`
	}{Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/"}
	normalized := make([]string, 0, len(request.Objects))
	for _, object := range request.Objects {
		key, keyErr := normalizeKey(object.Key)
		if keyErr != nil || key == "" {
			writeError(w, http.StatusBadRequest, "InvalidRequest", "invalid key")
			return
		}
		if !checkDelete(credential, key) {
			writeError(w, http.StatusForbidden, "AccessDenied", "delete not allowed for key")
			return
		}
		normalized = append(normalized, key)
	}
	for _, key := range normalized {
		if _, err := g.client.DeleteObject(r.Context(), &s3.DeleteObjectInput{
			Bucket: aws.String(g.cfg.UpstreamBucket), Key: aws.String(g.upstreamKey(key)),
		}); err != nil {
			response.Errors = append(response.Errors, errorEntry{Key: key, Code: "InternalError", Message: sign.RedactDefault(err.Error())})
			continue
		}
		if !request.Quiet {
			response.Deleted = append(response.Deleted, deletedEntry{Key: key})
		}
	}
	writeXML(w, http.StatusOK, response)
}

func (g *Gateway) validateCleanupAllowed() error {
	if g.cfg.Prefix == "" && !g.cfg.AllowEmptyPrefixCleanup {
		return fmt.Errorf("refusing cleanup with empty upstream prefix; set allow_empty_prefix_cleanup to opt in")
	}
	return nil
}

func (g *Gateway) cleanup(ctx context.Context) (int, error) {
	if err := g.validateCleanupAllowed(); err != nil {
		return 0, err
	}
	prefix := g.upstreamKey("")
	deleted := 0
	var continuation *string
	for {
		output, err := g.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String(g.cfg.UpstreamBucket), Prefix: aws.String(prefix), ContinuationToken: continuation,
		})
		if err != nil {
			return deleted, err
		}
		batchDeleted, deleteErr := g.deleteListedObjects(ctx, output.Contents)
		deleted += batchDeleted
		if deleteErr != nil {
			return deleted, deleteErr
		}
		if !aws.ToBool(output.IsTruncated) {
			return deleted, nil
		}
		continuation = output.NextContinuationToken
	}
}

func (g *Gateway) deleteListedObjects(ctx context.Context, contents []types.Object) (int, error) {
	deleted := 0
	for start := 0; start < len(contents); start += 1000 {
		end := start + 1000
		if end > len(contents) {
			end = len(contents)
		}
		objects := make([]types.ObjectIdentifier, 0, end-start)
		for _, object := range contents[start:end] {
			objects = append(objects, types.ObjectIdentifier{Key: object.Key})
		}
		if len(objects) == 0 {
			continue
		}
		if _, err := g.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(g.cfg.UpstreamBucket), Delete: &types.Delete{Objects: objects, Quiet: aws.Bool(true)},
		}); err != nil {
			return deleted, err
		}
		deleted += len(objects)
	}
	return deleted, nil
}

func (g *Gateway) count(ctx context.Context) (int, error) {
	prefix := g.upstreamKey("")
	count := 0
	var continuation *string
	for {
		output, err := g.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: aws.String(g.cfg.UpstreamBucket), Prefix: aws.String(prefix), ContinuationToken: continuation,
		})
		if err != nil {
			return count, err
		}
		count += len(output.Contents)
		if !aws.ToBool(output.IsTruncated) {
			return count, nil
		}
		continuation = output.NextContinuationToken
	}
}
