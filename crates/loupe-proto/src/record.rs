// Wire records own payloads; source marker types need no incidental traits.
macro_rules! record_impls {
	($name:ident<$($source:ident),+> { $($field:ident),+ $(,)? }) => {
		impl<$($source: loupe_provenance::Source),+> Clone for $name<$($source),+> {
			fn clone(&self) -> Self { Self { $($field: self.$field.clone()),+ } }
		}
		impl<$($source: loupe_provenance::Source),+> PartialEq for $name<$($source),+> {
			fn eq(&self, other: &Self) -> bool { true $(&& self.$field == other.$field)+ }
		}
		impl<$($source: loupe_provenance::Source),+> Eq for $name<$($source),+> {}
		impl<$($source: loupe_provenance::Source),+> std::fmt::Debug for $name<$($source),+> {
			fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				f.debug_struct(stringify!($name))
					$(.field(stringify!($source), &$source::NAME))+
					.field("content", &"[redacted]").finish()
			}
		}
	};
}

// Key source labels are fieldless markers without comparison traits.
macro_rules! keyed_request_impls {
	($name:ident { $key:ident, $payload:ident }) => {
		impl<K: Source> Clone for $name<K> {
			fn clone(&self) -> Self {
				Self {
					protocol_version: self.protocol_version,
					$key: self.$key.clone(),
					$payload: self.$payload.clone(),
				}
			}
		}
		impl<K: Source> PartialEq for $name<K> {
			fn eq(&self, other: &Self) -> bool {
				self.protocol_version == other.protocol_version
					&& self.$key == other.$key
					&& self.$payload == other.$payload
			}
		}
		impl<K: Source> Eq for $name<K> {}
		// Fields use redacted typed owners and closed protocol metadata.
		impl<K: Source> std::fmt::Debug for $name<K> {
			fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				f.debug_struct(stringify!($name))
					.field("protocol_version", &self.protocol_version)
					.field(stringify!($key), &self.$key)
					.field(stringify!($payload), &self.$payload)
					.finish()
			}
		}
		impl<K: Source> $name<K> {
			pub fn digest(&self) -> Result<[u8; 32], serde_json::Error> {
				Ok(loupe_core::canonical::digest(&loupe_core::canonical::canonical_bytes(
					&serde_json::to_value(self)?,
				)))
			}
		}
	};
}
