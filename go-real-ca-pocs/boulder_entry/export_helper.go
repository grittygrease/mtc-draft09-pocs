package entry

// UnmarshalMTCLE exports unmarshalMTCLE for external black-box testing without modifying upstream entry.go.
func UnmarshalMTCLE(input []byte) (*MTCLogEntry, error) {
	return unmarshalMTCLE(input)
}
