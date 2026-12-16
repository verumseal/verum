// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SealAnchor
/// @notice A thin, append-only witness for Verum seals. Each workspace has an owner and one sealer key.
/// The sealer writes one Merkle root per period; a root can never be overwritten.
contract SealAnchor {
    struct Workspace {
        address owner;
        address sealer;
    }

    struct Root {
        bytes32 root;
        uint32 count;
    }

    mapping(bytes32 => Workspace) public workspaces;
    mapping(bytes32 => mapping(uint64 => Root)) private roots;

    event WorkspaceRegistered(bytes32 indexed workspaceId, address indexed owner, address sealer);
    event SealerRotated(bytes32 indexed workspaceId, address indexed oldSealer, address indexed newSealer);
    event RootAnchored(bytes32 indexed workspaceId, uint64 indexed hourStart, bytes32 root, uint32 count);

    error WorkspaceTaken();
    error NotOwner();
    error NotSealer();
    error AlreadyAnchored();
    error ZeroValue();

    function registerWorkspace(bytes32 workspaceId, address sealer) external {
        if (sealer == address(0)) revert ZeroValue();
        if (workspaces[workspaceId].owner != address(0)) revert WorkspaceTaken();
        workspaces[workspaceId] = Workspace(msg.sender, sealer);
        emit WorkspaceRegistered(workspaceId, msg.sender, sealer);
    }

    /// @notice Replace a leaked or retired sealer key. Only the workspace owner can do this.
    function rotateSealer(bytes32 workspaceId, address newSealer) external {
        Workspace storage w = workspaces[workspaceId];
        if (msg.sender != w.owner) revert NotOwner();
        if (newSealer == address(0)) revert ZeroValue();
        emit SealerRotated(workspaceId, w.sealer, newSealer);
        w.sealer = newSealer;
    }

    function anchorRoot(bytes32 workspaceId, uint64 hourStart, bytes32 merkleRoot, uint32 entryCount) external {
        Workspace storage w = workspaces[workspaceId];
        if (w.sealer == address(0) || msg.sender != w.sealer) revert NotSealer();
        if (merkleRoot == bytes32(0) || entryCount == 0) revert ZeroValue();
        if (roots[workspaceId][hourStart].root != bytes32(0)) revert AlreadyAnchored();
        roots[workspaceId][hourStart] = Root(merkleRoot, entryCount);
        emit RootAnchored(workspaceId, hourStart, merkleRoot, entryCount);
    }

    function getRoot(bytes32 workspaceId, uint64 hourStart) external view returns (bytes32 root, uint32 count) {
        Root memory r = roots[workspaceId][hourStart];
        return (r.root, r.count);
    }
}
