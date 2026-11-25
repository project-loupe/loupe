//! Closed lists of repository files whose change reaches past the source refs
//! that name them. Only the file name counts, at any depth, with ASCII case
//! ignored: a build tool or reader on a case-insensitive file system accepts
//! every spelling, and a match only widens what is reviewed again.

/// Files through which a project states its security model.
const SECURITY_MODEL: &[&str] = &["security.md"];

/// Dependency manifests, lockfiles and build scripts.
const FORCE_ALL: &[&str] = &[
	// Git and version pins
	".gitmodules",
	".tool-versions",
	// Rust
	"cargo.toml",
	"cargo.lock",
	"build.rs",
	"rust-toolchain",
	"rust-toolchain.toml",
	// JavaScript
	"package.json",
	"package-lock.json",
	"npm-shrinkwrap.json",
	"yarn.lock",
	"pnpm-lock.yaml",
	"pnpm-workspace.yaml",
	"bun.lock",
	"bun.lockb",
	"deno.json",
	"deno.jsonc",
	"deno.lock",
	"binding.gyp",
	// Go
	"go.mod",
	"go.sum",
	"go.work",
	"go.work.sum",
	// Python
	"pyproject.toml",
	"setup.py",
	"setup.cfg",
	"poetry.lock",
	"pipfile",
	"pipfile.lock",
	"uv.lock",
	"pdm.lock",
	"pylock.toml",
	"pixi.toml",
	"pixi.lock",
	"environment.yml",
	"environment.yaml",
	"constraints.txt",
	// Ruby
	"gemfile",
	"gemfile.lock",
	"gems.rb",
	"gems.locked",
	"rakefile",
	// PHP
	"composer.json",
	"composer.lock",
	// Java, Kotlin and Scala
	"pom.xml",
	"build.xml",
	"ivy.xml",
	"build.gradle",
	"build.gradle.kts",
	"settings.gradle",
	"settings.gradle.kts",
	"gradle.properties",
	"gradle.lockfile",
	"gradle-wrapper.properties",
	"libs.versions.toml",
	"build.sbt",
	"build.sc",
	"build.mill",
	// Erlang and Elixir
	"mix.exs",
	"mix.lock",
	"rebar.config",
	"rebar.lock",
	// Swift, Objective-C and Dart
	"package.swift",
	"package.resolved",
	"podfile",
	"podfile.lock",
	"cartfile",
	"cartfile.resolved",
	"pubspec.yaml",
	"pubspec.lock",
	// .NET
	"packages.config",
	"packages.lock.json",
	"directory.build.props",
	"directory.build.targets",
	"directory.packages.props",
	"global.json",
	"nuget.config",
	// C and C++
	"makefile",
	"gnumakefile",
	"makefile.am",
	"makefile.in",
	"configure",
	"configure.ac",
	"configure.in",
	"cmakelists.txt",
	"meson.build",
	"meson.options",
	"meson_options.txt",
	"sconstruct",
	"sconscript",
	"wscript",
	"conanfile.txt",
	"conanfile.py",
	"conan.lock",
	"vcpkg.json",
	// Haskell, OCaml and Zig
	"cabal.project",
	"cabal.project.freeze",
	"stack.yaml",
	"stack.yaml.lock",
	"dune",
	"dune-project",
	"build.zig",
	"build.zig.zon",
	// Build systems of any language
	"build",
	"build.bazel",
	"workspace",
	"workspace.bazel",
	"module.bazel",
	"module.bazel.lock",
	"build.sh",
	"justfile",
	"dockerfile",
	"containerfile",
	"flake.nix",
	"flake.lock",
	"default.nix",
	"shell.nix",
];

const FORCE_ALL_SUFFIXES: &[&str] = &[
	".bzl",
	".cabal",
	".cmake",
	".csproj",
	".fsproj",
	".gemspec",
	".mk",
	".nimble",
	".opam",
	".podspec",
	".rockspec",
	".sbt",
	".vbproj",
	".vcxproj",
];

/// The raw path names a source of the project's security model.
pub fn is_security_model_source(raw_path: &[u8]) -> bool {
	listed(SECURITY_MODEL, file_name(raw_path))
}

/// A change of the file at the raw path affects every unit. Security-model
/// sources are the other list.
pub fn forces_review_of_all(raw_path: &[u8]) -> bool {
	let name = file_name(raw_path);
	listed(FORCE_ALL, name)
		|| FORCE_ALL_SUFFIXES.iter().any(|suffix| ends_with(name, suffix.as_bytes()))
		|| is_requirements_file(name)
		|| is_cargo_config(raw_path)
}

/// Either list matches, which marks an inventory entry for the agent.
pub fn is_highlighted(raw_path: &[u8]) -> bool {
	is_security_model_source(raw_path) || forces_review_of_all(raw_path)
}

fn file_name(raw_path: &[u8]) -> &[u8] {
	raw_path.rsplit(|byte| *byte == b'/').next().unwrap_or(raw_path)
}

fn listed(names: &[&str], name: &[u8]) -> bool {
	names.iter().any(|candidate| candidate.as_bytes().eq_ignore_ascii_case(name))
}

fn starts_with(name: &[u8], prefix: &[u8]) -> bool {
	name.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn ends_with(name: &[u8], suffix: &[u8]) -> bool {
	name.len()
		.checked_sub(suffix.len())
		.and_then(|start| name.get(start..))
		.is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

/// pip's conventional `requirements.txt`, `requirements-dev.txt` and the
/// `.in` sources of pip-tools.
fn is_requirements_file(name: &[u8]) -> bool {
	starts_with(name, b"requirements") && (ends_with(name, b".txt") || ends_with(name, b".in"))
}

/// Cargo reads its configuration only from a directory of this name.
fn is_cargo_config(raw_path: &[u8]) -> bool {
	let mut parts = raw_path.rsplit(|byte| *byte == b'/');
	let (Some(name), Some(directory)) = (parts.next(), parts.next()) else { return false };
	directory.eq_ignore_ascii_case(b".cargo") && listed(&["config", "config.toml"], name)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn security_model_sources_match_by_file_name() {
		for path in ["SECURITY.md", "docs/SECURITY.md", ".github/Security.MD", "a/b/c/security.md"]
		{
			assert!(is_security_model_source(path.as_bytes()), "{path}");
			assert!(is_highlighted(path.as_bytes()), "{path}");
			assert!(!forces_review_of_all(path.as_bytes()), "{path}");
		}
		for path in ["SECURITY.md/readme", "SECURITY.rst", "my-SECURITY.md", "SECURITY.md.txt", ""]
		{
			assert!(!is_security_model_source(path.as_bytes()), "{path}");
		}
		assert!(is_security_model_source(b"dir\xff/SECURITY.md"), "a path need not be UTF-8");
		assert!(!is_security_model_source(b"SECURITY.md\xff"));
	}

	#[test]
	fn manifests_lockfiles_and_build_scripts_force_all() {
		for path in [
			"Cargo.toml",
			"crates/x/Cargo.lock",
			"build.rs",
			".cargo/config.toml",
			"sub/.cargo/config",
			"package.json",
			"web/pnpm-lock.yaml",
			"go.sum",
			"requirements.txt",
			"requirements-dev.in",
			"CMakeLists.txt",
			"cmake/Find.cmake",
			"GNUmakefile",
			"x.gemspec",
			"App.CSPROJ",
			"BUILD",
			".gitmodules",
		] {
			assert!(forces_review_of_all(path.as_bytes()), "{path}");
			assert!(is_highlighted(path.as_bytes()), "{path}");
			assert!(!is_security_model_source(path.as_bytes()), "{path}");
		}
		for path in [
			"src/lib.rs",
			"config.toml",
			"cargo/config.toml",
			"Cargo.toml.orig",
			"src/build/mod.rs",
			"requirements.md",
			"",
		] {
			assert!(!is_highlighted(path.as_bytes()), "{path}");
		}
	}

	#[test]
	fn list_entries_are_lowercase_and_unique() {
		let names: Vec<_> =
			SECURITY_MODEL.iter().chain(FORCE_ALL).chain(FORCE_ALL_SUFFIXES).collect();
		for (index, name) in names.iter().enumerate() {
			assert!(!name.is_empty() && !name.bytes().any(|byte| byte.is_ascii_uppercase()));
			assert!(!names[..index].contains(name), "{name}");
		}
	}
}
