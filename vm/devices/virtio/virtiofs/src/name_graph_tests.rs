// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::VirtioFs;
use crate::name_graph::NameNode;
use crate::tests::request;
use fuse::Fuse;
use fuse::protocol::FUSE_GETATTR_FH;
use fuse::protocol::FUSE_ROOT_ID as ROOT;
use std::path::PathBuf;
use test_with_tracing::test;
use zerocopy::FromZeros;

fn lookup(fs: &VirtioFs, parent: u64, name: &str) -> u64 {
    fs.lookup(&request(parent), name.as_ref()).unwrap().nodeid
}

fn size(fs: &VirtioFs, node: u64) -> u64 {
    fs.get_attr(&request(node), 0, 0).unwrap().attr.size
}

#[test]
fn link_unlink_and_replacement_preserve_the_surviving_binding() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let node = lookup(&fs, ROOT, "file");
    let handle = fs.open(&request(node), lx::O_RDONLY as u32).unwrap().fh;
    assert_eq!(
        fs.link(&request(ROOT), "alias".as_ref(), node)
            .unwrap()
            .nodeid,
        node
    );
    fs.unlink(&request(ROOT), "file".as_ref()).unwrap();
    assert_eq!(size(&fs, node), 8);
    fs.unlink(&request(ROOT), "alias".as_ref()).unwrap();
    std::fs::write(tmp.path().join("alias"), b"new").unwrap();
    assert_eq!(
        fs.get_attr(&request(node), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_eq!(
        fs.get_attr(&request(node), FUSE_GETATTR_FH, handle)
            .unwrap()
            .attr
            .size,
        8
    );
    assert_ne!(lookup(&fs, ROOT, "alias"), node);
}

#[test]
fn directory_move_rebuilds_descendants_without_repair_lookups() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("old/sub")).unwrap();
    std::fs::create_dir(tmp.path().join("other")).unwrap();
    std::fs::write(tmp.path().join("old/sub/file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let old = lookup(&fs, ROOT, "old");
    let sub = lookup(&fs, old, "sub");
    let file = lookup(&fs, sub, "file");
    let other = lookup(&fs, ROOT, "other");
    assert_eq!(size(&fs, file), 8);
    fs.rename(&request(ROOT), "old".as_ref(), other, "moved".as_ref(), 0)
        .unwrap();
    std::fs::create_dir_all(tmp.path().join("old/sub")).unwrap();
    std::fs::write(tmp.path().join("old/sub/file"), b"replacement").unwrap();
    assert_eq!(size(&fs, file), 8);
    fs.open(&request(file), (lx::O_WRONLY | lx::O_TRUNC) as u32)
        .unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join("other/moved/sub/file")).unwrap(),
        b""
    );
    assert_eq!(
        std::fs::read(tmp.path().join("old/sub/file")).unwrap(),
        b"replacement"
    );
}

#[test]
fn observed_host_directory_rename_repairs_descendant_bindings() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("old")).unwrap();
    std::fs::write(tmp.path().join("old/file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let dir = lookup(&fs, ROOT, "old");
    let file = lookup(&fs, dir, "file");
    std::fs::rename(tmp.path().join("old"), tmp.path().join("new")).unwrap();
    assert!(fs.get_attr(&request(file), 0, 0).is_err());
    assert_eq!(lookup(&fs, ROOT, "new"), dir);
    assert_eq!(size(&fs, file), 8);
}

#[test]
fn forgetting_parent_does_not_disconnect_live_children() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("old")).unwrap();
    std::fs::write(tmp.path().join("old/file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let dir = lookup(&fs, ROOT, "old");
    let file = lookup(&fs, dir, "file");
    fs.forget(dir, 1);
    let _new_dir = lookup(&fs, ROOT, "old");
    fs.rename(&request(ROOT), "old".as_ref(), ROOT, "new".as_ref(), 0)
        .unwrap();
    assert_eq!(size(&fs, file), 8);
}

#[test]
fn case_variant_unlink_invalidates_all_spellings_without_host_queries() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("mixed"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let file = lookup(&fs, ROOT, "mixed");
    assert_eq!(lookup(&fs, ROOT, "MIXED"), file);
    fs.unlink(&request(ROOT), "Mixed".as_ref()).unwrap();
    std::fs::write(tmp.path().join("mixed"), b"replacement").unwrap();
    assert_eq!(
        fs.get_attr(&request(file), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_ne!(lookup(&fs, ROOT, "mixed"), file);
}

#[test]
fn ambiguous_case_sensitive_names_fail_closed_until_normal_lookup() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("case")).unwrap();
    let volume = lxutil::LxVolume::new(tmp.path()).unwrap();
    volume
        .set_xattr("case", "system.wsl_case_sensitive", b"1", 0)
        .unwrap();
    std::fs::write(tmp.path().join("case/foo"), b"lower").unwrap();
    std::fs::write(tmp.path().join("case/FOO"), b"upper").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let dir = lookup(&fs, ROOT, "case");
    let lower = lookup(&fs, dir, "foo");
    let upper = lookup(&fs, dir, "FOO");
    assert_ne!(lower, upper);
    assert_eq!(size(&fs, upper), 5);
    fs.unlink(&request(dir), "foo".as_ref()).unwrap();
    assert_eq!(
        fs.get_attr(&request(upper), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_eq!(lookup(&fs, dir, "FOO"), upper);
    assert_eq!(size(&fs, upper), 5);
}

#[test]
fn observed_replacement_removes_stale_alias_without_a_verification_syscall() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    std::fs::hard_link(tmp.path().join("file"), tmp.path().join("survivor")).unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let file = lookup(&fs, ROOT, "survivor");
    assert_eq!(lookup(&fs, ROOT, "file"), file);
    std::fs::remove_file(tmp.path().join("file")).unwrap();
    std::fs::write(tmp.path().join("file"), b"replacement").unwrap();
    assert_eq!(
        fs.get_attr(&request(file), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_ne!(lookup(&fs, ROOT, "file"), file);
    assert_eq!(size(&fs, file), 8);
}

#[test]
fn failed_namespace_operation_does_not_update_the_graph() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let file = lookup(&fs, ROOT, "file");
    assert!(
        fs.rename(&request(ROOT), "file".as_ref(), ROOT, "new".as_ref(), 2)
            .is_err()
    );
    assert_eq!(size(&fs, file), 8);
    assert_eq!(lookup(&fs, ROOT, "file"), file);
}

#[test]
fn graph_rejects_parent_cycles_without_native_operations() {
    let root = NameNode::root(PathBuf::new(), true);
    let child = NameNode::child(&root, "child".as_ref(), true);
    child.publish().unwrap();
    assert_eq!(
        root.attach(&child, "loop".as_ref()).unwrap_err(),
        lx::Error::ELOOP
    );
    assert_eq!(child.path().unwrap(), PathBuf::from("child"));
}

#[test]
fn dedup_hit_observes_alias_and_fresh_metadata_with_balanced_references() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    std::fs::hard_link(tmp.path().join("file"), tmp.path().join("alias")).unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let file = lookup(&fs, ROOT, "file");
    assert_eq!(lookup(&fs, ROOT, "alias"), file);
    std::fs::write(tmp.path().join("alias"), b"changed contents").unwrap();
    let fresh = fs.lookup(&request(ROOT), "alias".as_ref()).unwrap();
    assert_eq!(fresh.nodeid, file);
    assert_eq!(fresh.attr.size, 16);
    fs.unlink(&request(ROOT), "file".as_ref()).unwrap();
    assert_eq!(size(&fs, file), 16);
    fs.forget(file, 2);
    assert_eq!(size(&fs, file), 16);
    fs.forget(file, 1);
    assert!(fs.get_inode(file).is_err());
}

#[test]
fn lookup_type_replacement_does_not_take_the_dedup_hit_path() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    std::fs::hard_link(tmp.path().join("file"), tmp.path().join("survivor")).unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let old = lookup(&fs, ROOT, "file");
    std::fs::remove_file(tmp.path().join("file")).unwrap();
    std::fs::create_dir(tmp.path().join("file")).unwrap();
    let new = fs.lookup(&request(ROOT), "file".as_ref()).unwrap();
    assert_ne!(new.nodeid, old);
    assert!(lx::s_isdir(new.attr.mode));
    assert_eq!(
        fs.get_attr(&request(old), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
}

#[test]
fn readdirplus_dedup_hit_adds_exactly_one_lookup_reference() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("file"), b"original").unwrap();
    let fs = VirtioFs::new(tmp.path(), None).unwrap();
    let file = lookup(&fs, ROOT, "file");
    let directory = fs.open_dir(&request(ROOT), lx::O_RDONLY as u32).unwrap();
    let mut read = fuse::protocol::fuse_read_in::new_zeroed();
    read.fh = directory.fh;
    read.size = 4096;
    assert!(!fs.read_dir_plus(&request(ROOT), &read).unwrap().is_empty());
    fs.forget(file, 1);
    assert_eq!(size(&fs, file), 8);
    fs.forget(file, 1);
    assert!(fs.get_inode(file).is_err());
}
