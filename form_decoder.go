package main

import (
	"fmt"
	"net/url"
)

type decodedFormField struct {
	Name     []byte
	Value    []byte
	HasValue bool
}

// formDecoder mirrors the eBPF form parser: raw delimiters are processed before
// decoding, and decoded bytes are emitted exactly once.
type formDecoder struct {
	name         []byte
	value        []byte
	inValue      bool
	percentState uint8
	highNibble   byte
	touched      bool
	completed    []decodedFormField
}

func (d *formDecoder) Feed(chunk []byte) error {
	for _, raw := range chunk {
		if d.percentState == 0 {
			if raw == '&' {
				if field := d.finishField(); field != nil {
					d.completed = append(d.completed, *field)
				}
				continue
			}
			if raw == '=' && !d.inValue {
				d.inValue = true
				d.touched = true
				continue
			}
			if raw == '%' {
				d.percentState = 1
				d.touched = true
				continue
			}
			if raw == '+' {
				raw = ' '
			}
			d.appendDecoded(raw)
			continue
		}
		nibble, ok := formHexNibble(raw)
		if !ok {
			return fmt.Errorf("invalid percent escape")
		}
		if d.percentState == 1 {
			d.highNibble = nibble
			d.percentState = 2
			continue
		}
		d.percentState = 0
		d.appendDecoded(d.highNibble<<4 | nibble)
	}
	return nil
}

func (d *formDecoder) appendDecoded(b byte) {
	d.touched = true
	if d.inValue {
		d.value = append(d.value, b)
	} else {
		d.name = append(d.name, b)
	}
}

func (d *formDecoder) finishField() *decodedFormField {
	if !d.touched && len(d.name) == 0 && len(d.value) == 0 && !d.inValue {
		return nil
	}
	field := &decodedFormField{Name: append([]byte(nil), d.name...), Value: append([]byte(nil), d.value...), HasValue: d.inValue}
	d.name = d.name[:0]
	d.value = d.value[:0]
	d.inValue = false
	d.touched = false
	d.percentState = 0
	d.highNibble = 0
	return field
}

func (d *formDecoder) Finish() ([]decodedFormField, error) {
	if d.percentState != 0 {
		return nil, fmt.Errorf("truncated percent escape")
	}
	if field := d.finishField(); field != nil {
		d.completed = append(d.completed, *field)
	}
	fields := append([]decodedFormField(nil), d.completed...)
	d.completed = nil
	return fields, nil
}

func decodeFormComponent(raw []byte) ([]byte, error) {
	decoded, err := url.QueryUnescape(string(raw))
	if err != nil {
		return nil, err
	}
	return []byte(decoded), nil
}

func formHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}
