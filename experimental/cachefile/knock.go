package cachefile

import (
	"encoding/binary"
	"time"

	"github.com/sagernet/bbolt"
)

// neko: the SPA carrier that opened a node on a network (protocol/knock), across restarts of the core. The key is
// the knock outbound's hash of the node and the network; the value, the carrier and when it was learned.
var bucketKnockCarrier = []byte("knock_carrier")

func (c *CacheFile) LoadKnockCarrier(key string) (carrier int32, learned time.Time, loaded bool) {
	c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketKnockCarrier)
		if bucket == nil {
			return nil
		}
		value := bucket.Get([]byte(key))
		if len(value) != 12 {
			return nil
		}
		carrier = int32(binary.BigEndian.Uint32(value))
		learned = time.Unix(int64(binary.BigEndian.Uint64(value[4:])), 0)
		loaded = true
		return nil
	})
	return
}

func (c *CacheFile) StoreKnockCarrier(key string, carrier int32, learned time.Time) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := c.createBucket(t, bucketKnockCarrier)
		if err != nil {
			return err
		}
		value := binary.BigEndian.AppendUint32(nil, uint32(carrier))
		value = binary.BigEndian.AppendUint64(value, uint64(learned.Unix()))
		return bucket.Put([]byte(key), value)
	})
}

func (c *CacheFile) DeleteKnockCarrier(key string) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketKnockCarrier)
		if bucket == nil {
			return nil
		}
		return bucket.Delete([]byte(key))
	})
}
