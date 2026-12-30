//! Geographical area descriptions (TS 23.032 clause 7): the shapes carried in positioning messages.
//!
//! Spare bits are ignored on receipt and written as zero. **verify**: the figures of the high accuracy
//! shapes with a fixed uncertainty range (7.3.3a-1 and 7.3.6a-1) are drawings that could not be read;
//! their layout is taken from the scalable shapes without the range bits.

use nas_wire::{Error, Reader, Writer};

const BAD: Error = Error::Invalid {
    what: "geographical area description",
};

/// A point as coded in clause 6.1: 24 bits of latitude (sign and magnitude) and longitude.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Point {
    pub south: bool,
    /// 0 to 2^23 - 1.
    pub latitude: u32,
    /// -2^23 to 2^23 - 1.
    pub longitude: i32,
}

impl Point {
    /// Lower bound of the coded range, in degrees, negative south.
    pub fn latitude_degrees(&self) -> f64 {
        let x = f64::from(self.latitude) * 90.0 / f64::from(1u32 << 23);
        if self.south { -x } else { x }
    }

    pub fn longitude_degrees(&self) -> f64 {
        f64::from(self.longitude) * 360.0 / f64::from(1u32 << 24)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let latitude = r.u24()?;
        let longitude = r.u24()?;
        Ok(Self {
            south: latitude & 0x80_0000 != 0,
            latitude: latitude & 0x7F_FFFF,
            // sign extension of 24 bits
            longitude: ((longitude << 8) as i32) >> 8,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        if self.latitude > 0x7F_FFFF || !(-0x80_0000..=0x7F_FFFF).contains(&self.longitude) {
            return Err(BAD);
        }
        w.u24(u32::from(self.south) << 23 | self.latitude);
        w.u24(self.longitude as u32 & 0xFF_FFFF);
        Ok(())
    }
}

/// A high accuracy point (clause 6.1a): 32 bits each, two's complement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct HighAccuracyPoint {
    pub latitude: i32,
    pub longitude: i32,
}

impl HighAccuracyPoint {
    pub fn latitude_degrees(&self) -> f64 {
        f64::from(self.latitude) * 90.0 / f64::from(1u32 << 31)
    }

    pub fn longitude_degrees(&self) -> f64 {
        f64::from(self.longitude) * 180.0 / f64::from(1u32 << 31)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            latitude: r.u32()? as i32,
            longitude: r.u32()? as i32,
        })
    }

    fn write(&self, w: &mut Writer) {
        w.u32(self.latitude as u32);
        w.u32(self.longitude as u32);
    }
}

/// Uncertainty in metres for the 7-bit code K (clause 6.2).
pub fn uncertainty_metres(k: u8) -> f64 {
    10.0 * (1.1f64.powi(i32::from(k)) - 1.0)
}

/// Uncertainty of altitude in metres (clause 6.4).
pub fn altitude_uncertainty_metres(k: u8) -> f64 {
    45.0 * (1.025f64.powi(i32::from(k)) - 1.0)
}

/// High accuracy uncertainty in metres (clause 6.2a).
pub fn high_accuracy_uncertainty_metres(k: u8) -> f64 {
    0.3 * (1.02f64.powi(i32::from(k)) - 1.0)
}

/// High accuracy extended uncertainty in metres (clause 6.2b); 254 is 200 m and 255 more than that.
pub fn extended_uncertainty_metres(k: u8) -> f64 {
    match k {
        254.. => 200.0,
        _ => 0.3 * (1.02594f64.powi(i32::from(k)) - 1.0),
    }
}

/// The uncertainty ellipse of a point; each uncertainty is a 7-bit code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Ellipse {
    pub semi_major: u8,
    pub semi_minor: u8,
    /// Degrees from north, below 180.
    pub orientation: u8,
}

/// The ellipse of a high accuracy shape; each uncertainty is an 8-bit code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct HighAccuracyEllipse {
    pub semi_major: u8,
    pub semi_minor: u8,
    pub orientation: u8,
}

/// Altitude in metres above (or below) the WGS84 ellipsoid (clause 6.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Altitude {
    pub depth: bool,
    /// 15 bits.
    pub metres: u16,
}

/// A geographical area description.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Shape {
    Point(Point),
    PointUncertaintyCircle {
        point: Point,
        uncertainty: u8,
    },
    PointUncertaintyEllipse {
        point: Point,
        ellipse: Ellipse,
        confidence: u8,
    },
    /// 3 to 15 points.
    Polygon(Vec<Point>),
    PointAltitude {
        point: Point,
        altitude: Altitude,
    },
    PointAltitudeEllipsoid {
        point: Point,
        altitude: Altitude,
        ellipse: Ellipse,
        altitude_uncertainty: u8,
        confidence: u8,
    },
    Arc {
        point: Point,
        /// In units of 5 metres.
        inner_radius: u16,
        uncertainty_radius: u8,
        /// In units of 2 degrees.
        offset_angle: u8,
        /// The included angle is 2 degrees times this plus one.
        included_angle: u8,
        confidence: u8,
    },
    /// `extended` is set only with the scalable shape (type 13) using the extended range.
    HighAccuracyEllipse {
        point: HighAccuracyPoint,
        ellipse: HighAccuracyEllipse,
        confidence: u8,
        /// `Some` for the scalable shape: whether the extended uncertainty range is used.
        extended: Option<bool>,
    },
    HighAccuracyEllipsoid {
        point: HighAccuracyPoint,
        /// In units of 2^-7 metres; 22 bits, two's complement.
        altitude: i32,
        ellipse: HighAccuracyEllipse,
        confidence: u8,
        altitude_uncertainty: u8,
        vertical_confidence: u8,
        /// `Some` for the scalable shape: extended horizontal and vertical ranges.
        extended: Option<(bool, bool)>,
    },
}

fn seven(value: u8) -> Result<u8, Error> {
    if value > 0x7F { Err(BAD) } else { Ok(value) }
}

fn read_ellipse(r: &mut Reader<'_>) -> Result<Ellipse, Error> {
    Ok(Ellipse {
        semi_major: r.u8()? & 0x7F,
        semi_minor: r.u8()? & 0x7F,
        orientation: r.u8()?,
    })
}

fn write_ellipse(w: &mut Writer, e: &Ellipse) -> Result<(), Error> {
    w.u8(seven(e.semi_major)?);
    w.u8(seven(e.semi_minor)?);
    w.u8(e.orientation);
    Ok(())
}

fn read_altitude(r: &mut Reader<'_>) -> Result<Altitude, Error> {
    let v = r.u16()?;
    Ok(Altitude {
        depth: v & 0x8000 != 0,
        metres: v & 0x7FFF,
    })
}

fn write_altitude(w: &mut Writer, a: &Altitude) -> Result<(), Error> {
    if a.metres > 0x7FFF {
        return Err(BAD);
    }
    w.u16(u16::from(a.depth) << 15 | a.metres);
    Ok(())
}

impl Shape {
    /// The type of shape, bits 8 to 5 of the first octet (Table 2a).
    pub fn kind(&self) -> u8 {
        match self {
            Self::Point(_) => 0,
            Self::PointUncertaintyCircle { .. } => 1,
            Self::PointUncertaintyEllipse { .. } => 3,
            Self::Polygon(_) => 5,
            Self::PointAltitude { .. } => 8,
            Self::PointAltitudeEllipsoid { .. } => 9,
            Self::Arc { .. } => 10,
            Self::HighAccuracyEllipse { extended: None, .. } => 11,
            Self::HighAccuracyEllipsoid { extended: None, .. } => 12,
            Self::HighAccuracyEllipse { .. } => 13,
            Self::HighAccuracyEllipsoid { .. } => 14,
        }
    }

    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let first = r.u8()?;
        let kind = first >> 4;
        let shape = match kind {
            0 => Self::Point(Point::read(&mut r)?),
            1 => Self::PointUncertaintyCircle {
                point: Point::read(&mut r)?,
                uncertainty: r.u8()? & 0x7F,
            },
            3 => Self::PointUncertaintyEllipse {
                point: Point::read(&mut r)?,
                ellipse: read_ellipse(&mut r)?,
                confidence: r.u8()? & 0x7F,
            },
            5 => {
                let count = first & 0x0F;
                if count < 3 {
                    return Err(BAD);
                }
                Self::Polygon(
                    (0..count)
                        .map(|_| Point::read(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            8 => Self::PointAltitude {
                point: Point::read(&mut r)?,
                altitude: read_altitude(&mut r)?,
            },
            9 => Self::PointAltitudeEllipsoid {
                point: Point::read(&mut r)?,
                altitude: read_altitude(&mut r)?,
                ellipse: read_ellipse(&mut r)?,
                altitude_uncertainty: r.u8()? & 0x7F,
                confidence: r.u8()? & 0x7F,
            },
            10 => Self::Arc {
                point: Point::read(&mut r)?,
                inner_radius: r.u16()?,
                uncertainty_radius: r.u8()? & 0x7F,
                offset_angle: r.u8()?,
                included_angle: r.u8()?,
                confidence: r.u8()? & 0x7F,
            },
            11 | 13 => {
                let point = HighAccuracyPoint::read(&mut r)?;
                let ellipse = HighAccuracyEllipse {
                    semi_major: r.u8()?,
                    semi_minor: r.u8()?,
                    orientation: r.u8()?,
                };
                let last = r.u8()?;
                Self::HighAccuracyEllipse {
                    point,
                    ellipse,
                    confidence: last & 0x7F,
                    extended: (kind == 13).then_some(last & 0x80 != 0),
                }
            }
            12 | 14 => {
                let point = HighAccuracyPoint::read(&mut r)?;
                // 22 bits, sign extended
                let altitude = ((r.u24()? << 10) as i32) >> 10;
                let ellipse = HighAccuracyEllipse {
                    semi_major: r.u8()?,
                    semi_minor: r.u8()?,
                    orientation: r.u8()?,
                };
                let horizontal = r.u8()?;
                let altitude_uncertainty = r.u8()?;
                let vertical = r.u8()?;
                Self::HighAccuracyEllipsoid {
                    point,
                    altitude,
                    ellipse,
                    confidence: horizontal & 0x7F,
                    altitude_uncertainty,
                    vertical_confidence: vertical & 0x7F,
                    extended: (kind == 14)
                        .then_some((horizontal & 0x80 != 0, vertical & 0x80 != 0)),
                }
            }
            _ => return Err(BAD),
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(shape)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        let points = match self {
            Self::Polygon(p) if (3..=15).contains(&p.len()) => p.len() as u8,
            Self::Polygon(_) => return Err(BAD),
            _ => 0,
        };
        w.u8(self.kind() << 4 | points);
        match self {
            Self::Point(p) => p.write(&mut w)?,
            Self::PointUncertaintyCircle { point, uncertainty } => {
                point.write(&mut w)?;
                w.u8(seven(*uncertainty)?);
            }
            Self::PointUncertaintyEllipse {
                point,
                ellipse,
                confidence,
            } => {
                point.write(&mut w)?;
                write_ellipse(&mut w, ellipse)?;
                w.u8(seven(*confidence)?);
            }
            Self::Polygon(list) => list.iter().try_for_each(|p| p.write(&mut w))?,
            Self::PointAltitude { point, altitude } => {
                point.write(&mut w)?;
                write_altitude(&mut w, altitude)?;
            }
            Self::PointAltitudeEllipsoid {
                point,
                altitude,
                ellipse,
                altitude_uncertainty,
                confidence,
            } => {
                point.write(&mut w)?;
                write_altitude(&mut w, altitude)?;
                write_ellipse(&mut w, ellipse)?;
                w.u8(seven(*altitude_uncertainty)?);
                w.u8(seven(*confidence)?);
            }
            Self::Arc {
                point,
                inner_radius,
                uncertainty_radius,
                offset_angle,
                included_angle,
                confidence,
            } => {
                point.write(&mut w)?;
                w.u16(*inner_radius);
                w.u8(seven(*uncertainty_radius)?);
                w.u8(*offset_angle);
                w.u8(*included_angle);
                w.u8(seven(*confidence)?);
            }
            Self::HighAccuracyEllipse {
                point,
                ellipse,
                confidence,
                extended,
            } => {
                point.write(&mut w);
                w.bytes(&[ellipse.semi_major, ellipse.semi_minor, ellipse.orientation]);
                w.u8(u8::from(*extended == Some(true)) << 7 | seven(*confidence)?);
            }
            Self::HighAccuracyEllipsoid {
                point,
                altitude,
                ellipse,
                confidence,
                altitude_uncertainty,
                vertical_confidence,
                extended,
            } => {
                if !(-0x20_0000..=0x1F_FFFF).contains(altitude) {
                    return Err(BAD);
                }
                let (horizontal, vertical) = extended.unwrap_or_default();
                point.write(&mut w);
                w.u24(*altitude as u32 & 0x3F_FFFF);
                w.bytes(&[ellipse.semi_major, ellipse.semi_minor, ellipse.orientation]);
                w.u8(u8::from(horizontal) << 7 | seven(*confidence)?);
                w.u8(*altitude_uncertainty);
                w.u8(u8::from(vertical) << 7 | seven(*vertical_confidence)?);
            }
        }
        Ok(w.into_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(octets: &[u8]) -> Shape {
        let shape = Shape::decode(octets).unwrap();
        assert_eq!(shape.encode().unwrap(), octets);
        shape
    }

    #[test]
    fn points_and_uncertainty() {
        // figure 6: 45 degrees south (2^22), 90 degrees west (-2^22), code 20
        let shape = round_trip(&[0x10, 0xC0, 0, 0, 0xC0, 0, 0, 20]);
        let Shape::PointUncertaintyCircle { point, uncertainty } = shape else {
            panic!("circle expected");
        };
        assert_eq!(point.latitude_degrees(), -45.0);
        assert_eq!(point.longitude_degrees(), -90.0);
        // Table 1: code 20 is 57,3 m
        assert!((uncertainty_metres(uncertainty) - 57.3).abs() < 0.1);
        // figure 7: a triangle, the point count in the first octet
        let mut polygon = vec![0x53];
        polygon.extend([0; 18]);
        assert_eq!(round_trip(&polygon).kind(), 5);
        assert!(Shape::decode(&[0x52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn altitude_arc_and_high_accuracy() {
        // figure 9: 100 m depth
        let shape = round_trip(&[0x90, 0, 0, 1, 0, 0, 2, 0x80, 100, 5, 4, 90, 6, 67]);
        assert!(matches!(
            shape,
            Shape::PointAltitudeEllipsoid {
                altitude: Altitude {
                    depth: true,
                    metres: 100
                },
                ..
            }
        ));
        // figure 10
        round_trip(&[0xA0, 0, 0, 1, 0, 0, 2, 0x01, 0x00, 5, 10, 44, 67]);
        // figure 7.3.6b-1: altitude -1 (-1/128 m), extended horizontal range
        let mut octets = vec![0xE0, 0x40, 0, 0, 0, 0xC0, 0, 0, 0, 0x3F, 0xFF, 0xFF];
        octets.extend([1, 2, 3, 0x80 | 67, 9, 67]);
        let Shape::HighAccuracyEllipsoid {
            point,
            altitude,
            extended,
            ..
        } = round_trip(&octets)
        else {
            panic!("ellipsoid expected");
        };
        assert_eq!(point.latitude_degrees(), 45.0);
        assert_eq!(point.longitude_degrees(), -90.0);
        assert_eq!((altitude, extended), (-1, Some((true, false))));
        // Table 6.2a-1: code 20 is 0.14578 m
        assert!((high_accuracy_uncertainty_metres(20) - 0.14578).abs() < 1e-4);
    }
}
