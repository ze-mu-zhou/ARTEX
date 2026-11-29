// Package archivestore stores immutable cold-task packages in S3-compatible storage.
package archivestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"golang.org/x/sync/errgroup"
)

type Config struct {
	Endpoint, Region, Bucket, Prefix, AccessKey, SecretKey string
	PathStyle                                              bool
	SessionToken, SSE, KMSKeyID                            string
}

type Store struct {
	client         *s3.Client
	bucket, prefix string
	encryption     types.ServerSideEncryption
	kmsKeyID       string
}

// FromEnv returns nil for the default local backend. A configured but invalid
// backend is an error, never a silent fallback to the machine's local disk.
func FromEnv() (*Store, error) {
	cfg, remote, err := remoteConfigFromEnv()
	if err != nil || !remote {
		return nil, err
	}
	return New(cfg)
}

func remoteConfigFromEnv() (Config, bool, error) {
	switch os.Getenv("ARTEX_ARCHIVE_STORAGE") {
	case "", "local":
		return Config{}, false, nil
	case "s3":
		return Config{
			Endpoint: os.Getenv("ARTEX_ARCHIVE_S3_ENDPOINT"), Region: os.Getenv("ARTEX_ARCHIVE_S3_REGION"),
			Bucket: os.Getenv("ARTEX_ARCHIVE_S3_BUCKET"), Prefix: os.Getenv("ARTEX_ARCHIVE_S3_PREFIX"),
			AccessKey: os.Getenv("ARTEX_ARCHIVE_S3_ACCESS_KEY_ID"), SecretKey: os.Getenv("ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY"),
			PathStyle:    os.Getenv("ARTEX_ARCHIVE_S3_PATH_STYLE") == "true",
			SessionToken: os.Getenv("ARTEX_ARCHIVE_S3_SESSION_TOKEN"),
			SSE:          os.Getenv("ARTEX_ARCHIVE_S3_SSE"), KMSKeyID: os.Getenv("ARTEX_ARCHIVE_S3_KMS_KEY_ID"),
		}, true, nil
	default:
		return Config{}, false, errors.New("ARTEX_ARCHIVE_STORAGE must be local or s3")
	}
}

func New(c Config) (*Store, error) {
	if err := validateArchiveEndpoint(c.Endpoint); err != nil {
		return nil, err
	}
	c.Prefix = strings.Trim(c.Prefix, "/")
	if c.Prefix == "" {
		c.Prefix = "artex/tasks"
	}
	if path.Clean(c.Prefix) != c.Prefix || strings.Contains(c.Prefix, "..") || strings.ContainsAny(c.Prefix, "\\?#") {
		return nil, errors.New("invalid archive S3 prefix")
	}
	if c.Bucket == "" || strings.ContainsAny(c.Bucket, "/\\:@?# ") {
		return nil, errors.New("a valid archive S3 bucket is required")
	}
	explicitCredentials := c.AccessKey != "" || c.SecretKey != "" || c.SessionToken != ""
	if explicitCredentials && (c.AccessKey == "" || c.SecretKey == "") {
		return nil, errors.New("archive S3 access key and secret key must both be set when overriding AWS credentials")
	}
	if err := c.configureEncryption(); err != nil {
		return nil, err
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	// Load shared AWS settings (including custom CAs) for both credential modes.
	httpClient := awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
		t.ResponseHeaderTimeout = 60 * time.Second
	})
	options := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(c.Region), awsconfig.WithHTTPClient(httpClient),
	}
	if explicitCredentials {
		options = append(options, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(c.AccessKey, c.SecretKey, c.SessionToken)))
	}
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), options...)
	if err != nil {
		return nil, fmt.Errorf("load archive S3 AWS configuration: %w", err)
	}
	// The SDK's default client still follows 307/308. Use its CA-configured
	// transport, but never redirect a signed archive request to another origin.
	configuredClient, ok := cfg.HTTPClient.(*awshttp.BuildableClient)
	if !ok {
		return nil, fmt.Errorf("unexpected archive HTTP client %T", cfg.HTTPClient)
	}
	cfg.HTTPClient = &http.Client{
		Transport: configuredClient.GetTransport(), Timeout: configuredClient.GetTimeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(c.Endpoint)
		o.UsePathStyle = c.PathStyle
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return &Store{client: client, bucket: c.Bucket, prefix: c.Prefix + "/",
		encryption: types.ServerSideEncryption(c.SSE), kmsKeyID: c.KMSKeyID}, nil
}

func (c *Config) configureEncryption() error {
	if c.SSE == "" {
		c.SSE = "AES256"
	}
	if c.SSE != "AES256" && c.SSE != "aws:kms" {
		return errors.New("archive S3 SSE must be AES256 or aws:kms; encryption cannot be disabled")
	}
	if c.KMSKeyID != "" && c.SSE != "aws:kms" {
		return errors.New("archive S3 KMS key requires SSE=aws:kms")
	}
	if c.KMSKeyID != "" {
		key, err := arn.Parse(c.KMSKeyID)
		if err != nil || key.Service != "kms" || key.Region == "" || key.AccountID == "" ||
			!strings.HasPrefix(key.Resource, "key/") || len(key.Resource) <= len("key/") {
			return errors.New("archive S3 KMS key must be a full key ARN, not an alias or bare key ID")
		}
	}
	return nil
}

func validateArchiveEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	loopback := false
	if err == nil {
		loopback = u.Hostname() == "localhost"
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			loopback = ip.IsLoopback()
		}
	}
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && (u.Scheme != "http" || !loopback)) {
		return errors.New("archive S3 endpoint must be an HTTPS origin (HTTP allowed only on loopback)")
	}
	return nil
}

func (s *Store) URI(taskID, archiveID int64, checksum string) string {
	return "s3://" + s.bucket + "/" + s.prefix + fmt.Sprintf("task-%d-%d-%s.tar.zst", taskID, archiveID, checksum)
}

func (s *Store) key(uri string) (string, error) {
	if s == nil {
		return "", errors.New("S3 archive storage is not configured")
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "s3" || u.Host != s.bucket || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("archive object is outside the configured bucket")
	}
	key := strings.TrimPrefix(u.Path, "/")
	if !strings.HasPrefix(key, s.prefix) || len(key) <= len(s.prefix) || path.Clean(key) != key || strings.Contains(key, "\\") {
		return "", errors.New("archive object is outside the configured prefix")
	}
	return key, nil
}

func (s *Store) Validate(uri string) error { _, err := s.key(uri); return err }

func closeArchiveReader(c io.Closer) {
	if err := c.Close(); err != nil {
		slog.Debug("close archive read handle", "err", err)
	}
}

// Upload verifies the entire uploaded object by reading it back, including
// multipart uploads whose ETag is not a checksum. Callers retain source data
// until verification succeeds and PostgreSQL commits the remote location.
func (s *Store) Upload(ctx context.Context, uri, filename, checksum string) error {
	key, err := s.key(uri)
	if err != nil {
		return err
	}
	if decoded, err := hex.DecodeString(checksum); err != nil || len(decoded) != sha256.Size {
		return errors.New("invalid archive SHA-256")
	}
	f, err := os.OpenInRoot(filepath.Dir(filename), filepath.Base(filename))
	if err != nil {
		return err
	}
	defer closeArchiveReader(f)
	info, err := f.Stat()
	if err != nil {
		return err
	}
	versionID, err := s.uploadFile(ctx, key, f, info.Size(), checksum)
	if err != nil {
		return fmt.Errorf("upload archive: %w", err)
	}
	if err := s.readVerified(ctx, key, io.Discard, checksum, info.Size(), true); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		// Versioned buckets require deleting the version just uploaded; an
		// unversioned DELETE would only hide it behind a delete marker.
		_, cleanupErr := s.client.DeleteObject(cleanupCtx, &s3.DeleteObjectInput{
			Bucket: aws.String(s.bucket), Key: aws.String(key), VersionId: versionID,
		})
		if cleanupErr != nil {
			return errors.Join(err, fmt.Errorf("delete unverified archive: %w", cleanupErr))
		}
		return err
	}
	return nil
}

const archivePartSize = 8 << 20

// uploadFile returns the version to delete if read-back verification fails.
func (s *Store) uploadFile(ctx context.Context, key string, f *os.File, size int64, checksum string) (*string, error) {
	bucket, objectKey := aws.String(s.bucket), aws.String(key)
	contentType := aws.String("application/zstd")
	metadata := map[string]string{"sha256": checksum}
	var kmsKey *string
	if s.kmsKeyID != "" {
		kmsKey = aws.String(s.kmsKeyID)
	}
	if size <= archivePartSize {
		result, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: bucket, Key: objectKey, Body: f, ContentType: contentType,
			Metadata: metadata, ServerSideEncryption: s.encryption, SSEKMSKeyId: kmsKey,
		})
		if err != nil {
			return nil, err
		}
		return result.VersionId, nil
	}
	// Directory buckets require a checksum on each part.
	var algorithm types.ChecksumAlgorithm
	if strings.HasSuffix(s.bucket, "--x-s3") {
		algorithm = types.ChecksumAlgorithmCrc32
	}
	upload, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: bucket, Key: objectKey, ContentType: contentType,
		Metadata: metadata, ServerSideEncryption: s.encryption, SSEKMSKeyId: kmsKey,
		ChecksumAlgorithm: algorithm,
	})
	if err != nil {
		return nil, err
	}
	if aws.ToString(upload.UploadId) == "" {
		return nil, errors.New("S3 returned an empty multipart upload ID")
	}
	parts, err := s.uploadParts(ctx, objectKey, upload.UploadId, f, size, algorithm)
	if err == nil {
		var result *s3.CompleteMultipartUploadOutput
		result, err = s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: bucket, Key: objectKey, UploadId: upload.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
		})
		if err == nil {
			return result.VersionId, nil
		}
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, cleanupErr := s.client.AbortMultipartUpload(cleanupCtx, &s3.AbortMultipartUploadInput{
		Bucket: bucket, Key: objectKey, UploadId: upload.UploadId,
	})
	if cleanupErr != nil {
		return nil, errors.Join(err, fmt.Errorf("abort archive multipart upload: %w", cleanupErr))
	}
	return nil, err
}

func (s *Store) uploadParts(ctx context.Context, objectKey, uploadID *string, f *os.File, size int64, algorithm types.ChecksumAlgorithm) ([]types.CompletedPart, error) {
	// S3 limits an upload to 10,000 parts. Grow the part size for large files.
	chunk := max(int64(archivePartSize), size/10000+1)
	parts := make([]types.CompletedPart, 1+(size-1)/chunk)
	group, partCtx := errgroup.WithContext(ctx)
	group.SetLimit(2)
	for number := int32(1); int(number) <= len(parts); number++ {
		if partCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			start := int64(number-1) * chunk
			length := min(chunk, size-start)
			result, err := s.client.UploadPart(partCtx, &s3.UploadPartInput{
				Bucket: aws.String(s.bucket), Key: objectKey, UploadId: uploadID, PartNumber: &number,
				Body: io.NewSectionReader(f, start, length), ContentLength: aws.Int64(length),
				ChecksumAlgorithm: algorithm,
			})
			if err != nil {
				return err
			}
			parts[number-1] = types.CompletedPart{
				PartNumber: &number, ETag: result.ETag,
				ChecksumCRC32: result.ChecksumCRC32, ChecksumCRC32C: result.ChecksumCRC32C,
				ChecksumCRC64NVME: result.ChecksumCRC64NVME, ChecksumMD5: result.ChecksumMD5,
				ChecksumSHA1: result.ChecksumSHA1, ChecksumSHA256: result.ChecksumSHA256,
				ChecksumSHA512: result.ChecksumSHA512, ChecksumXXHASH64: result.ChecksumXXHASH64,
				ChecksumXXHASH128: result.ChecksumXXHASH128, ChecksumXXHASH3: result.ChecksumXXHASH3,
			}
			return nil
		})
	}
	return parts, group.Wait()
}

func (s *Store) readVerified(ctx context.Context, key string, out io.Writer, checksum string, expectedSize int64, requireEncryption bool) error {
	if decoded, err := hex.DecodeString(checksum); err != nil || len(decoded) != sha256.Size {
		return errors.New("invalid archive SHA-256")
	}
	if expectedSize < 0 {
		return errors.New("invalid archive size")
	}
	object, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		return fmt.Errorf("inspect archive: %w", err)
	}
	if requireEncryption && (object.ServerSideEncryption != s.encryption ||
		(s.encryption == types.ServerSideEncryptionAwsKms && (aws.ToString(object.SSEKMSKeyId) == "" ||
			(s.kmsKeyID != "" && aws.ToString(object.SSEKMSKeyId) != s.kmsKeyID)))) {
		return errors.New("remote archive did not confirm the requested server-side encryption; source data retained")
	}
	if object.ContentLength == nil || *object.ContentLength != expectedSize || aws.ToString(object.ETag) == "" {
		return errors.New("remote archive size mismatch or missing ETag; source data retained")
	}
	// Commit only complete, validated chunks to the output and hash. A broken
	// connection can then retry its chunk without duplicating bytes or restarting
	// a multi-gigabyte read. IfMatch pins every request to the same object.
	h := sha256.New()
	for offset := int64(0); offset < expectedSize; {
		end := offset + min(archiveReadChunkSize, expectedSize-offset) - 1
		data, err := s.readArchiveChunk(ctx, key, aws.ToString(object.ETag), offset, end, expectedSize)
		if err != nil {
			return err
		}
		n, err := out.Write(data)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		_, _ = h.Write(data)
		offset += int64(len(data))
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), checksum) {
		return errors.New("remote archive size or SHA-256 mismatch; source data retained")
	}
	return nil
}

const (
	archiveReadChunkSize = int64(8 << 20)
	archiveReadAttempts  = 5
)

func (s *Store) readArchiveChunk(ctx context.Context, key, etag string, start, end, total int64) ([]byte, error) {
	var lastErr error
	for attempt := range archiveReadAttempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if attempt > 0 {
			timer := time.NewTimer((250 * time.Millisecond) << (attempt - 1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		data, retryable, err := s.readArchiveChunkOnce(ctx, key, etag, start, end, total)
		if err == nil {
			return data, nil
		}
		if !retryable {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("read archive bytes %d-%d after %d attempts: %w", start, end, archiveReadAttempts, lastErr)
}

func (s *Store) readArchiveChunkOnce(ctx context.Context, key, etag string, start, end, total int64) ([]byte, bool, error) {
	requestCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	object, err := s.client.GetObject(requestCtx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String(key), IfMatch: aws.String(etag),
		Range: aws.String(fmt.Sprintf("bytes=%d-%d", start, end)),
	}, func(o *s3.Options) {
		// This loop owns both HTTP and interrupted-body retries: at most five
		// wire requests per chunk, rather than five times the SDK's attempts.
		o.RetryMaxAttempts = 1
	})
	if err != nil {
		var networkError net.Error
		var responseError *awshttp.ResponseError
		throttled := errors.As(err, &responseError) && responseError.HTTPStatusCode() == http.StatusTooManyRequests
		shouldRetry := throttled || retry.NewStandard().IsErrorRetryable(err) || errors.As(err, &networkError) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded)
		return nil, shouldRetry, fmt.Errorf("read archive range: %w", err)
	}
	defer closeArchiveReader(object.Body)
	want := end - start + 1
	if aws.ToString(object.ETag) != etag || aws.ToString(object.ContentRange) != fmt.Sprintf("bytes %d-%d/%d", start, end, total) || object.ContentLength == nil || *object.ContentLength != want {
		return nil, false, errors.New("remote archive changed or returned an invalid byte range; source data retained")
	}
	data, err := io.ReadAll(io.LimitReader(object.Body, want+1))
	if err != nil {
		return nil, true, err
	}
	if int64(len(data)) < want {
		return nil, true, io.ErrUnexpectedEOF
	}
	if int64(len(data)) != want {
		return nil, false, errors.New("remote archive range exceeds its declared size")
	}
	return data, false, nil
}

func (s *Store) Download(ctx context.Context, uri, filename, checksum string, size int64) (err error) {
	key, err := s.key(uri)
	if err != nil {
		return err
	}
	if size <= 0 {
		return errors.New("invalid archive size")
	}
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return err
	}
	defer closeArchiveReader(root)
	name := filepath.Base(filename)
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			err = errors.Join(err, root.Remove(name))
		}
	}()
	if err := s.readVerified(ctx, key, f, checksum, size, false); err != nil {
		return err
	}
	return f.Sync()
}

func (s *Store) Delete(ctx context.Context, uri string) error {
	key, err := s.key(uri)
	if err != nil {
		return err
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	return err
}
