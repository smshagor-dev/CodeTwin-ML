//! Stage 6: Spring Boot + NestJS route extraction through the real
//! `ProjectIndexService`, with A/B/C rescans and historical immutability.

use codetwin_core::{route_snapshot, Database, ProjectIndexService};
use std::fs;

fn routes(db: &Database, project: &str, run: &str) -> Vec<String> {
    route_snapshot::route_members(db.connection(), project, run)
        .unwrap()
        .into_iter()
        .map(|m| format!("{} {}", m.http_method, m.path_template))
        .collect()
}

#[test]
fn spring_controller_routes_are_indexed_with_rescan_and_history() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("UserController.java"),
        "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n    @GetMapping(\"/{id}\")\n    public Object get(Long id) { return null; }\n\n    @PostMapping\n    public void create() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();
    let a_routes = routes(&db, &a.project_id, &a.run_id);
    assert!(a_routes.contains(&"GET /api/users/{id}".to_string()), "spring GET: {a_routes:?}");
    assert!(a_routes.contains(&"POST /api/users".to_string()), "spring POST: {a_routes:?}");

    // Rescan B: replace the GET handler with a DELETE one.
    fs::write(
        dir.path().join("UserController.java"),
        "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n    @DeleteMapping(\"/{id}\")\n    public void remove(Long id) {}\n\n    @PostMapping\n    public void create() {}\n}\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let b_routes = routes(&db, &b.project_id, &b.run_id);
    assert!(b_routes.contains(&"DELETE /api/users/{id}".to_string()), "spring DELETE after rescan: {b_routes:?}");
    assert!(!b_routes.contains(&"GET /api/users/{id}".to_string()), "the removed GET is gone from B");

    // Historical run A is immutable.
    let a_again = routes(&db, &a.project_id, &a.run_id);
    assert!(a_again.contains(&"GET /api/users/{id}".to_string()), "run A route history unchanged");
}

#[test]
fn nestjs_controller_routes_are_indexed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("users.controller.ts"),
        "@Controller('users')\nexport class UsersController {\n  @Get(':id')\n  findOne(id: string) { return id; }\n\n  @Post()\n  create() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    let r = routes(&db, &run.project_id, &run.run_id);
    assert!(r.contains(&"GET /users/:id".to_string()), "nestjs GET: {r:?}");
    assert!(r.contains(&"POST /users".to_string()), "nestjs POST: {r:?}");
}

#[test]
fn plain_java_class_contributes_no_routes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Helper.java"),
        "public class Helper {\n    public void run() {}\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    assert!(routes(&db, &run.project_id, &run.run_id).is_empty(), "a non-controller class yields no routes");
}
