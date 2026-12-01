package cachefile

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime/debug"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

const fakeipBucketPrefix = "fakeip_"

var (
	bucketFakeIP        = []byte(fakeipBucketPrefix + "address")
	bucketFakeIPDomain4 = []byte(fakeipBucketPrefix + "domain4")
	bucketFakeIPDomain6 = []byte(fakeipBucketPrefix + "domain6")
	keyMetadata         = []byte(fakeipBucketPrefix + "metadata")
)

func (c *CacheFile) FakeIPMetadata() *adapter.FakeIPMetadata {
	var metadata adapter.FakeIPMetadata
	err := c.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		if bucket == nil {
			return os.ErrNotExist
		}
		metadataBinary := bucket.Get(keyMetadata)
		if len(metadataBinary) == 0 {
			return os.ErrInvalid
		}
		return metadata.UnmarshalBinary(metadataBinary)
	})
	if err != nil {
		return nil
	}
	return &metadata
}

func (c *CacheFile) FakeIPSaveMetadata(metadata *adapter.FakeIPMetadata) error {
	return c.batch(func(tx *bbolt.Tx) error {
		return putFakeIPMetadata(tx, metadata)
	})
}

func (c *CacheFile) FakeIPReserve(metadata *adapter.FakeIPMetadata, current netip.Addr, reservedEnd netip.Addr) error {
	return c.batch(func(tx *bbolt.Tx) error {
		err := putFakeIPMetadata(tx, metadata)
		if err != nil {
			return err
		}
		return deleteFakeIPRange(tx, current, reservedEnd)
	})
}

func putFakeIPMetadata(tx *bbolt.Tx, metadata *adapter.FakeIPMetadata) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
	if err != nil {
		return err
	}
	metadataBinary, err := metadata.MarshalBinary()
	if err != nil {
		return err
	}
	return bucket.Put(keyMetadata, metadataBinary)
}

func deleteFakeIPRange(tx *bbolt.Tx, current netip.Addr, reservedEnd netip.Addr) error {
	bucket := tx.Bucket(bucketFakeIP)
	if bucket == nil {
		return nil
	}
	var domainBucket *bbolt.Bucket
	if current.Is4() {
		domainBucket = tx.Bucket(bucketFakeIPDomain4)
	} else {
		domainBucket = tx.Bucket(bucketFakeIPDomain6)
	}
	from := current.AsSlice()
	to := reservedEnd.AsSlice()
	wrapped := bytes.Compare(to, from) <= 0
	var addresses, domains [][]byte
	cursor := bucket.Cursor()
	for key, value := cursor.Seek(from); key != nil; key, value = cursor.Next() {
		if !wrapped && bytes.Compare(key, to) > 0 {
			break
		}
		if len(key) == len(from) && !bytes.Equal(key, from) {
			addresses = append(addresses, key)
			domains = append(domains, value)
		}
	}
	if wrapped {
		for key, value := cursor.First(); key != nil && bytes.Compare(key, to) <= 0; key, value = cursor.Next() {
			if len(key) == len(from) {
				addresses = append(addresses, key)
				domains = append(domains, value)
			}
		}
	}
	for i, address := range addresses {
		err := bucket.Delete(address)
		if err != nil {
			return err
		}
		if domainBucket != nil && bytes.Equal(domainBucket.Get(domains[i]), address) {
			err = domainBucket.Delete(domains[i])
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *CacheFile) FakeIPStore(address netip.Addr, domain string) error {
	return c.batch(func(tx *bbolt.Tx) error {
		return putFakeIP(tx, address, domain)
	})
}

func putFakeIP(tx *bbolt.Tx, address netip.Addr, domain string) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
	if err != nil {
		return err
	}
	oldDomain := bucket.Get(address.AsSlice())
	err = bucket.Put(address.AsSlice(), []byte(domain))
	if err != nil {
		return err
	}
	if address.Is4() {
		bucket, err = tx.CreateBucketIfNotExists(bucketFakeIPDomain4)
	} else {
		bucket, err = tx.CreateBucketIfNotExists(bucketFakeIPDomain6)
	}
	if err != nil {
		return err
	}
	if oldDomain != nil && bytes.Equal(bucket.Get(oldDomain), address.AsSlice()) {
		if err := bucket.Delete(oldDomain); err != nil {
			return err
		}
	}
	return bucket.Put([]byte(domain), address.AsSlice())
}

// neko: an address given and the store's range pointer after it, written by one writer in the order given
type fakeIPWrite struct {
	address  netip.Addr
	domain   string
	metadata *adapter.FakeIPMetadata
}

// FakeIPStoreAsyncWithMetadata (neko) keeps the address visible to lookups at once and writes it in the background
// with metadata in one transaction, in the order the addresses were given: whatever ends the core, the file never
// holds an address past the range pointer it holds, so the next core does not give that address to another name.
func (c *CacheFile) FakeIPStoreAsyncWithMetadata(address netip.Addr, domain string, metadata *adapter.FakeIPMetadata, logger logger.Logger) {
	c.saveFakeIPAccess.Lock()
	c.pendFakeIP(address, domain)
	if c.saveFakeIPClosing {
		// the database is closing: kept for lookups until then, not written
		c.saveFakeIPAccess.Unlock()
		return
	}
	c.saveFakeIPQueue = append(c.saveFakeIPQueue, fakeIPWrite{address, domain, metadata})
	start := !c.saveFakeIPWriting
	if start {
		c.saveFakeIPWriting = true
		c.saveFakeIPWait.Add(1)
	}
	c.saveFakeIPAccess.Unlock()
	if start {
		go c.writeFakeIP(logger)
	}
}

// writeFakeIP writes what is queued, all of it in one transaction, until the queue is empty.
func (c *CacheFile) writeFakeIP(logger logger.Logger) {
	defer c.saveFakeIPWait.Done()
	for {
		c.saveFakeIPAccess.Lock()
		queue := c.saveFakeIPQueue
		c.saveFakeIPQueue = nil
		if len(queue) == 0 {
			c.saveFakeIPWriting = false
			c.saveFakeIPAccess.Unlock()
			return
		}
		c.saveFakeIPAccess.Unlock()
		err := c.update(func(tx *bbolt.Tx) error {
			var metadata *adapter.FakeIPMetadata
			for _, w := range queue {
				if err := putFakeIP(tx, w.address, w.domain); err != nil {
					return err
				}
				if w.metadata != nil {
					metadata = w.metadata
				}
			}
			if metadata == nil {
				return nil
			}
			metadataBinary, err := metadata.MarshalBinary()
			if err != nil {
				return err
			}
			return tx.Bucket(bucketFakeIP).Put(keyMetadata, metadataBinary)
		})
		if err != nil {
			logger.Warn("save FakeIP cache: ", err)
		}
		c.saveFakeIPAccess.Lock()
		for _, w := range queue {
			c.unpendFakeIP(w.address, w.domain)
		}
		c.saveFakeIPAccess.Unlock()
	}
}

// pendFakeIP and unpendFakeIP keep an address being written visible to lookups; under saveFakeIPAccess. An entry
// a later address or name replaced stays.
func (c *CacheFile) pendFakeIP(address netip.Addr, domain string) {
	if oldDomain, loaded := c.saveDomain[address]; loaded {
		if address.Is4() {
			delete(c.saveAddress4, oldDomain)
		} else {
			delete(c.saveAddress6, oldDomain)
		}
	}
	c.saveDomain[address] = domain
	if address.Is4() {
		c.saveAddress4[domain] = address
	} else {
		c.saveAddress6[domain] = address
	}
}

func (c *CacheFile) unpendFakeIP(address netip.Addr, domain string) {
	if c.saveDomain[address] == domain {
		delete(c.saveDomain, address)
	}
	if address.Is4() {
		if c.saveAddress4[domain] == address {
			delete(c.saveAddress4, domain)
		}
	} else if c.saveAddress6[domain] == address {
		delete(c.saveAddress6, domain)
	}
}

// ClearFakeIP (neko) removes FakeDNS's addresses and the names they stand for from the cache file at path, which no
// core may have open: they are kept for a restart of the core under a running VPN, and are a record of the names
// asked. bbolt leaves a deleted bucket's bytes in its free pages, so what remains (rule-sets, selections) is copied
// to a new file that replaces this one. The old file's blocks are freed, not overwritten: on flash (f2fs above all)
// an overwrite goes elsewhere anyway. A file bbolt cannot read (it panics on corrupt pages) is removed, as the core
// itself resets one: no FakeDNS data stays behind either way. No file, or no FakeDNS in it: nothing to do.
func ClearFakeIP(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	compacted := path + ".compact"
	err := clearFakeIP(path, compacted)
	var corrupted corruptedError
	if errors.As(err, &corrupted) {
		_ = os.Remove(compacted)
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return E.Errors(err, rmErr)
		}
		return nil
	}
	return err
}

// corruptedError is a panic of bbolt's on the file: the file is beyond use.
type corruptedError struct{ reason any }

func (e corruptedError) Error() string { return fmt.Sprint("database corrupted: ", e.reason) }

func clearFakeIP(path, compacted string) (err error) {
	// bbolt reads pages straight from its mapping and never checks a page id against the file's size: a garbled id
	// faults (SIGBUS past the file's end, SIGSEGV past the mapping), which ends the process unless this goroutine
	// turns faults into panics, as bbolt does for its freelist and Check (restored after the recover below)
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	var db, dst *bbolt.DB
	defer func() {
		if r := recover(); r != nil {
			if dst != nil {
				_ = dst.Close()
			}
			if db != nil {
				_ = db.Close()
			}
			err = corruptedError{r}
		}
	}()
	db, err = bbolt.Open(path, 0o666, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		if E.IsMulti(err, bboltErrors.ErrInvalid, bboltErrors.ErrChecksum, bboltErrors.ErrVersionMismatch) {
			return corruptedError{err}
		}
		return err
	}
	found := false
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, bucketName := range [][]byte{bucketFakeIP, bucketFakeIPDomain4, bucketFakeIPDomain6} {
			if tx.Bucket(bucketName) == nil {
				continue
			}
			found = true
			if err := tx.DeleteBucket(bucketName); err != nil {
				return err
			}
		}
		return nil
	})
	var panicErr bbolt.PanickedError
	if errors.As(err, &panicErr) {
		db.Close()
		return corruptedError{panicErr.Reason}
	}
	if err != nil || !found {
		db.Close()
		return err
	}
	_ = os.Remove(compacted)
	dst, err = bbolt.Open(compacted, 0o666, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		db.Close()
		return err
	}
	err = bbolt.Compact(dst, db, 0)
	db.Close()
	closeErr := dst.Close()
	dst = nil
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(compacted)
		if errors.As(err, &panicErr) {
			return corruptedError{panicErr.Reason}
		}
		return err
	}
	return os.Rename(compacted, path)
}

func (c *CacheFile) FakeIPStoreAsync(address netip.Addr, domain string, logger logger.Logger) {
	// neko: the ordered writer, as FakeIPStoreAsyncWithMetadata
	c.FakeIPStoreAsyncWithMetadata(address, domain, nil, logger)
}

func (c *CacheFile) FakeIPLoad(address netip.Addr) (string, bool) {
	c.saveFakeIPAccess.RLock()
	cachedDomain, cached := c.saveDomain[address]
	c.saveFakeIPAccess.RUnlock()
	if cached {
		return cachedDomain, true
	}
	var domain string
	_ = c.view(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketFakeIP)
		if bucket == nil {
			return nil
		}
		domain = string(bucket.Get(address.AsSlice()))
		return nil
	})
	return domain, domain != ""
}

func (c *CacheFile) FakeIPLoadDomain(domain string, isIPv6 bool) (netip.Addr, bool) {
	var (
		cachedAddress netip.Addr
		cached        bool
	)
	c.saveFakeIPAccess.RLock()
	if !isIPv6 {
		cachedAddress, cached = c.saveAddress4[domain]
	} else {
		cachedAddress, cached = c.saveAddress6[domain]
	}
	c.saveFakeIPAccess.RUnlock()
	if cached {
		return cachedAddress, true
	}
	var address netip.Addr
	_ = c.view(func(tx *bbolt.Tx) error {
		var bucket *bbolt.Bucket
		if isIPv6 {
			bucket = tx.Bucket(bucketFakeIPDomain6)
		} else {
			bucket = tx.Bucket(bucketFakeIPDomain4)
		}
		if bucket == nil {
			return nil
		}
		address = M.AddrFromIP(bucket.Get([]byte(domain)))
		return nil
	})
	return address, address.IsValid()
}

func (c *CacheFile) FakeIPReset() error {
	return c.batch(func(tx *bbolt.Tx) error {
		for _, bucketName := range [][]byte{bucketFakeIP, bucketFakeIPDomain4, bucketFakeIPDomain6} {
			if tx.Bucket(bucketName) == nil {
				continue
			}
			err := tx.DeleteBucket(bucketName)
			if err != nil {
				return err
			}
		}
		return nil
	})
}
